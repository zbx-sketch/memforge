"""MemForge：内存镜像取证分析 Web 工具（FastAPI 后端）。

用法：
    python app.py --image "C:\\path\\Target.vmem"
    python app.py --db data\\Target.vmem-2.0GB.db      # 复用一个已解析的库
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import sys
import threading
import time
import webbrowser

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles

# Windows 控制台默认 GBK：中文路径/日志会 UnicodeEncodeError 直接崩，必须固定 UTF-8
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        pass

# 打包后（PyInstaller）本 exe 同时充当 Vol3 引擎：--vol-worker 时把参数交给 volatility3
if "--vol-worker" in sys.argv:
    _i = sys.argv.index("--vol-worker")
    sys.argv = ["vol"] + sys.argv[_i + 1:]
    # 打包后目录扫描不可用：显式 import 全部插件模块，让 framework 能发现
    try:
        import importlib as _il
        from core._manifest import PLUGIN_MODULES as _PM
        for _m in _PM:
            try:
                _il.import_module(_m)
            except Exception:  # noqa: BLE001
                pass
    except Exception:  # noqa: BLE001
        pass
    from volatility3.cli import main as _vol_main
    _vol_main()
    raise SystemExit(0)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core import plugins as P            # noqa: E402
from core import scanner as S            # noqa: E402
from core.db import Store                # noqa: E402
from core.jobs import JobManager, build_tree  # noqa: E402
from core.volwrap import VolRunner       # noqa: E402
from core.vol2 import Vol2Runner, find_vol2 as find_vol2_exe
from core.memproc import MemProcMounter, find_exe as find_memproc  # noqa: E402

_FROZEN = bool(getattr(sys, "frozen", False))
HERE = (getattr(sys, "_MEIPASS", None) or os.path.dirname(sys.executable)) if _FROZEN \
    else os.path.dirname(os.path.abspath(__file__))
APP_DIR = os.path.dirname(sys.executable) if _FROZEN else HERE
WEB = os.path.join(HERE, "web")


def _user_data_dir() -> str:
    """数据放用户目录，重打包/换目录都不丢已解析的库。"""
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA") or APP_DIR
    d = os.path.join(base, "MemForge")
    try:
        os.makedirs(d, exist_ok=True)
        return d
    except OSError:
        return APP_DIR


_USER_DATA = _user_data_dir()
DATA = os.path.join(_USER_DATA, "data")
EXTRACT = os.path.join(_USER_DATA, "extract")

VERSION = "2.0.7"

STATE: dict = {}


def _startup_log(msg: str) -> None:
    """启动过程写日志：双击闪退时黑窗口一闪而过，没有日志根本没法查。"""
    try:
        p = os.path.join(_USER_DATA, "startup.log")
        with open(p, "a", encoding="utf-8") as fh:
            fh.write(time.strftime("%Y-%m-%d %H:%M:%S ") + msg + "\n")
    except OSError:
        pass


# ---------------- 初始化 ----------------
def db_path_for(image: str) -> str:
    name = os.path.basename(image)
    size = os.path.getsize(image)
    gb = size / (1024 ** 3)
    return os.path.join(DATA, f"{name}-{gb:.2f}GB.db")


def init_state(image: str | None, db: str | None, workers: int, vol_exe: str | None) -> None:
    os.makedirs(DATA, exist_ok=True)
    os.makedirs(EXTRACT, exist_ok=True)
    if db:
        path = db if os.path.isabs(db) else os.path.join(HERE, db)
        image = Store(path).get_meta("image") or image
    else:
        if not image or not os.path.isfile(image):
            raise SystemExit("镜像不存在：%s" % image)
        path = db_path_for(image)
    store = Store(path)
    store.reset_running()      # 清掉上次进程遗留的 running（僵尸任务）
    os_name = store.get_meta("os") or "windows"
    runner = VolRunner(image, vol_exe=vol_exe) if image else None
    jobs = JobManager(store, runner, os_name, max_workers=workers) if runner else None
    STATE.update({"image": image, "db": path, "store": store, "os": os_name,
                  "runner": runner, "jobs": jobs, "started": time.time(),
                  "workers": workers})
    if image and not store.get_meta("image"):
        store.set_meta("image", image)
        store.set_meta("image_size", os.path.getsize(image))
        store.set_meta("started", time.strftime("%Y-%m-%d %H:%M:%S"))




def _imageinfo_rows(text: str) -> list[dict]:
    """把 Vol2 imageinfo 的 "Key : Value" 文本解析成一行行，塞进「概览」标签。"""
    out = []
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        k, _, v = line.partition(":")
        k, v = k.strip(), v.strip()
        if not k or k.startswith("Volatility") or not v:
            continue
        out.append({"Variable": k, "Value": v})
    return out


def _ensure_tree(store: Store) -> None:
    """复用一个已有库时：pslist 有数据但没有 pstree，就现算一份（Vol2 后端专用）。"""
    try:
        if store.count(plugin="pstree") > 0 or store.count(plugin="pslist") == 0:
            return
        rows, _ = store.rows(None, "pslist", 0, 5000, None, "id", False)
        parsed = []
        for r in rows:
            raw = r.get("raw")
            if isinstance(raw, str):
                try:
                    raw = json.loads(raw)
                except (TypeError, ValueError):
                    raw = {}
            if isinstance(raw, dict) and raw:
                parsed.append(raw)
        tree = build_tree(parsed)
        if tree:
            n = store.replace_plugin_rows("process", "pstree", tree)
            store.job_end("pstree", "done", n, tab="process", label="进程树")
    except Exception:  # noqa: BLE001
        pass


def _try_vol2(store: Store) -> "JobManager | None":
    """Vol3 拿不到符号时，试 Vol2 后端。成功返回新的 JobManager。"""
    if not STATE.get("image"):
        return None
    try:
        find_vol2_exe()          # 没装就直接放弃
    except RuntimeError:
        return None
    try:
        cached = store.get_meta("profile") or None
        runner = Vol2Runner(STATE["image"], profile=cached)
        prof = runner.detect_profile()
        if not prof:
            return None
        store.set_meta("backend", "vol2")
        store.set_meta("profile", prof)
        rows = _imageinfo_rows(runner.imageinfo_text)
        # Vol3 在切换前可能已经往 overview 写过 windows.info 的行（那种带
        # Major/Minor 33036.65506 之类被读错的值），不清掉会和新数据混在一起
        try:
            store.replace_plugin_rows("overview", "windows.info", [])
        except Exception:  # noqa: BLE001
            pass
        if rows:
            store.replace_plugin_rows("overview", "imageinfo", rows)
            store.job_end("imageinfo", "done", len(rows))
        _ensure_tree(store)
        return JobManager(store, runner, "windows",
                          STATE.get("workers", 6), table=P.vol2_table())
    except Exception:  # noqa: BLE001
        return None


def _probe_vol3_pslist(runner) -> int:
    """同步跑一次 windows.pslist，返回进程条数。

    为什么光看 windows.info 不够：VMware 快照只导出 .vmem 而没带 .vmss 时，
    Vol3 的 windows.info **依然会成功**（内核基址、DTB、PDB 符号都认得），
    但 pslist 遍历 ActiveProcessLinks 时读到的每一页都是空的 → 返回 0 条。
    症状就是「标签全空、解析不出来」。这时候必须换 Vol2（它按 raw 直读）。
    实测 OtterCTF.vmem：Vol3 info 成功但 pslist 0 条 / 1 秒，
    Vol2 --profile=Win7SP1x64 pslist 2 秒出 44 个进程。
    """
    try:
        res = runner.run("windows.pslist.PsList", timeout=1200)
        n = len(res.get("rows") or [])
        _startup_log("vol3 pslist probe: %d rows rc=%s" % (n, res.get("rc")))
        return n
    except Exception as exc:  # noqa: BLE001
        _startup_log("vol3 pslist probe failed: %r" % exc)
        return 0


def _switch_to_vol2(store: Store) -> "JobManager | None":
    """切到 Vol2 后端（探测失败 / windows.info 报错时都走这里）。"""
    store.reset_jobs()
    v2jm = _try_vol2(store)
    if v2jm is None:
        return None
    STATE["jobs"] = v2jm
    STATE["backend"] = "vol2"
    STATE["vol2_runner"] = v2jm.runner
    store.set_meta("symbol_error", "")
    v2jm.start_phase(1)
    _auto_phase2(v2jm, store)
    return v2jm


def _force_vol2_start(store: Store) -> None:
    """--vol2：不管 Vol3 能不能解，直接用 Vol2 起。"""
    if _switch_to_vol2(store) is None:
        store.set_meta("symbol_error",
                       "Vol2 后端不可用：没找到 volatility 2.6 或 profile 识别失败")


def _symbol_gate(jm: JobManager, store: Store) -> None:
    """先只跑 windows.info。

    Volatility 3 依赖微软符号服务器上的 PDB；老内核（XP / 2003 / 部分 SP）
    的 PDB 微软根本没公开，这时每个插件都会白跑一遍 PDB 扫描 + 下载失败。
    先拿 info 探一次，失败就停在这里，别让 30 多个插件挨个超时。
    """
    import time as _t
    while True:
        _t.sleep(2)
        try:
            jobs = {j["plugin"]: j for j in store.jobs()}
        except Exception:  # noqa: BLE001
            return
        info = jobs.get("windows.info")
        if not info or info.get("status") == "running":
            continue
        if info.get("status") == "error":
            err = (info.get("error") or "").strip()
            store.reset_jobs()          # 清掉 Vol3 的失败记录（换后端）
            v2jm = _try_vol2(store)
            if v2jm is not None:
                STATE["jobs"] = v2jm
                STATE["backend"] = "vol2"
                STATE["vol2_runner"] = v2jm.runner
                store.set_meta("symbol_error", "")
                v2jm.start_phase(1)
                _auto_phase2(v2jm, store)
                return
            store.set_meta("symbol_error", err[-900:] or "windows.info 执行失败")
            return
        # 符号可用，但还要确认真的能读出进程：缺 .vmss 的 VMware .vmem
        # 会 info 成功、pslist 0 条。这种情况直接换 Vol2，别让 30 多个插件白跑。
        if _probe_vol3_pslist(jm.runner) == 0:
            if _switch_to_vol2(store) is not None:
                return
            store.set_meta("symbol_error",
                           "Vol3 能识别内核但读不出进程（多半是 .vmem 缺 .vmss 元数据），"
                           "Vol2 后端也不可用")
            return
        # 符号可用 → 跑剩下的 phase1，再自动接 phase2
        jm.start_phase(1)
        _auto_phase2(jm, store)
        return


def _auto_phase2(jm: JobManager, store: Store) -> None:
    """首屏（phase1）全跑完后自动接着跑 phase2，实现「先快后全」。"""
    import time as _t
    table = jm.table
    p1 = [p for p, v in table.items() if v[2] == 1]
    p2 = [p for p, v in table.items() if v[2] == 2]
    while True:
        _t.sleep(4)
        try:
            status = {j["plugin"]: j["status"] for j in store.jobs()}
            if not all(status.get(p) in ("done", "error") for p in p1):
                continue
            STATE.pop("pidmap", None)
            if all(p in status for p in p2):
                return
            started = jm.start_phase(2)
            if not started:
                return   # 没有可跑的了，收工（避免空转）
        except Exception:  # noqa: BLE001
            return

# ---------------- API ----------------
app = FastAPI(title="MemForge", docs_url="/api/docs")


def st() -> Store:
    if "store" not in STATE:
        raise HTTPException(503, "未初始化：请用 --image 指定内存镜像")
    return STATE["store"]


# ---------------- 哈希爆破 / LSA 解码 ----------------
@app.post("/api/crack/check")
def api_crack_check(payload: dict):
    """单密码校验：算 NTLM 再比对，CTF 里猜密码时最快。"""
    from core import crack as C
    pwd = payload.get("password") or ""
    hashes = [str(h) for h in (payload.get("hashes") or [])]
    if not hashes:
        raise HTTPException(400, "缺少 hashes")
    out = C.check_one(pwd, hashes)
    out["ok"] = out.get("match", False)
    return out


@app.post("/api/crack")
def api_crack(payload: dict):
    """按字典爆破 NTLM。targets: [{user, hash}]。

    engine:   auto（默认，有 hashcat 就用）/ hashcat / python
    wordlist: builtin（内置 131 条）/ rockyou（内置 1434 万）/ file（path 指定）
    """
    from core import crack as C
    targets = payload.get("targets") or []
    if not targets:
        raise HTTPException(400, "缺少 targets")
    mode = payload.get("mode") or "builtin"
    text = payload.get("text") or ""
    path = payload.get("path") or ""
    engine = str(payload.get("engine") or "auto").lower()
    wordlist = str(payload.get("wordlist") or "").lower()
    names = [t.get("user") or "" for t in targets]

    hc = C.find_hashcat()
    if not wordlist:
        # 没指定时：有 hashcat 就默认上 rockyou（10 秒），否则用内置小字典
        wordlist = "rockyou" if hc else "builtin"

    if wordlist == "rockyou" and engine in ("auto", "hashcat") and hc:
        wl, note = C.ensure_rockyou(os.path.join(_USER_DATA, "wordlists"))
        if not wl:
            raise HTTPException(500, note)
        res = C.crack_ntlm_hashcat(targets, wl, hc)
        res["dict_note"] = "%s（hashcat 后端）" % note
        return res

    if wordlist == "rockyou" and not hc:
        wl, note = C.ensure_rockyou(os.path.join(_USER_DATA, "wordlists"))
        if not wl:
            raise HTTPException(500, note)
        path = wl
        mode = "all"
        note += "；没找到 hashcat，退回纯 Python（会慢很多）"
    else:
        note = ""

    words, note2 = C.build_words(mode, text=text, path=path, target_names=names)
    if not words:
        raise HTTPException(400, "候选字典是空的：%s" % note2)
    limit = int(payload.get("limit") or 3_000_000)
    if len(words) > limit:
        words = words[:limit]
        note2 += "；已截断到 %d 条" % limit
    res = C.crack_ntlm(targets, words)
    res["dict_note"] = (note + "；" if note else "") + note2 + "（纯 Python 后端）"
    return res


def _vmm_vfs_read(path: str, max_bytes: int = 4 * 1024 * 1024) -> bytes | None:
    """用 MemProcFS bindings 读它自己的虚拟文件系统（/sys/net/netstat.txt 等）。

    不需要 Dokan、不需要 -mount：vmm.vfs 是库内的 VFS，直接 read 就行。
    """
    exe = find_memproc()
    if not exe:
        return None
    import core.lsa as _lsa
    try:
        vmm = _lsa._open_vmm(STATE.get("image") or "", exe)
    except Exception:  # noqa: BLE001
        return None
    if vmm is None:
        return None
    try:
        vfs = vmm.vfs
    except AttributeError:
        return None
    try:
        return vfs.read(path, max_bytes)
    except Exception:  # noqa: BLE001
        return None


@app.get("/api/netstat")
def api_netstat():
    """网络：优先 MemProcFS 的 netstat，回退 Vol2 的 connscan/sockets/sockscan。

    OtterCTF 这类镜像上 Vol2 的三个网络插件都返回 0 行（TCP 结构被覆盖），
    只有 MemProcFS 走内核池重建才能拿到连接。
    """
    s = st()
    rows = []
    src = ""
    note = ""

    # 1) MemProcFS
    blob = _vmm_vfs_read("/sys/net/netstat.txt", 4 * 1024 * 1024)
    if blob:
        try:
            text = blob.decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            text = ""
        # 表头：#  PID Proto State Src Dst Process
        for line in text.splitlines():
            line = line.rstrip()
            if not line or line.startswith("-") or line.lstrip().startswith("#"):
                continue
            parts = line.split(None, 5)
            if len(parts) < 6:
                continue
            idx, pid, proto, state, src_col = parts[0], parts[1], parts[2], parts[3], parts[4]
            rest = parts[5]
            # rest 里是 "Dst  Process ..."，按空白切，第一段是 Dst
            rp = rest.split(None, 1)
            dst = rp[0] if rp else ""
            proc = rp[1].strip() if len(rp) > 1 else ""
            rows.append({
                "Idx": idx, "PID": pid if pid.isdigit() else "", "Proto": proto,
                "State": state, "LocalAddr": src_col, "ForeignAddr": dst,
                "Process": proc,
            })
        if rows:
            src = "memprocfs"
    if not rows:
        # 2) Vol2 回退
        r2 = STATE.get("vol2_runner")
        if r2 is not None:
            for plug, col_map in (
                ("connscan", {"LocalAddr": "LocalAddr", "RemoteAddr": "ForeignAddr"}),
                ("sockets", {"LocalAddr": "LocalAddr", "RemoteAddr": "ForeignAddr"}),
            ):
                try:
                    res = r2.run(plug, timeout=600)
                except Exception:  # noqa: BLE001
                    continue
                for o in (res.get("rows") or []):
                    rows.append(o)
                if rows:
                    src = "vol2:" + plug
                    break
        if not rows:
            note = ("Vol2 的 connscan / sockets / sockscan 在这份镜像上都是 0 行（TCP 结构被覆盖）；"
                    "要网络连接需要在「文件系统」里配好 MemProcFS（设置 MEMFORGE_MEMPROCFS 或把 "
                    "MemProcFS 目录放到程序旁边）。")
    return {"rows": rows, "total": len(rows), "source": src or "none", "note": note}


@app.get("/api/hivescan_raw")
def api_hivescan_raw():
    """直接扫原始镜像字节找 regf 签名，不受 Vol2/Vol3 引擎限制。

    为什么需要它：Vol2 的 hivescan 只认「已挂载」的 hive（OtterCTF 上只有 13 个），
    内存里被卸载后残留的 hive 它看不见。这里按平铺 raw 扫 'regf' 魔数，
    再按 hive base block 头解析（文件名固定在 0x30 起 64 字节，没有长度字段）。

    判定有效 hive：seq1 == seq2 且 bins >= 4096。
    seq1 != seq2 说明该 hive 正在写（脏），bins=0 说明还没初始化完。
    """
    import datetime as _dt
    import struct as _st

    image = STATE.get("image")
    if not image or not os.path.isfile(image):
        raise HTTPException(400, "没有镜像")
    s = st()
    # 拿已知 hive 的名字做参照（Vol2 的 hivelist 给的是完整路径）
    known = {}
    try:
        hrows, _ = s.rows("registry", "hivelist", 0, 500, None, "id", False)
        for hr in hrows:
            o = json.loads(hr["raw"]) if isinstance(hr.get("raw"), str) else (hr.get("raw") or {})
            ph = o.get("Physical")
            if ph is None:
                continue
            try:
                known[int(str(ph), 0)] = o.get("Name") or ""
            except (TypeError, ValueError):
                pass
    except Exception:  # noqa: BLE001
        pass

    hits = []
    chunk = 16 * 1024 * 1024
    t0 = time.time()
    try:
        with open(image, "rb") as f:
            off = 0
            tail = b""
            while True:
                buf = f.read(chunk)
                if not buf:
                    break
                blob = tail + buf
                b0 = off - len(tail)
                i = 0
                while True:
                    i = blob.find(b"regf", i)
                    if i < 0:
                        break
                    if i + 0x200 <= len(blob):
                        bb = blob[i:i + 0x200]
                        try:
                            seq1, seq2 = _st.unpack_from("<II", bb, 4)
                            ft = _st.unpack_from("<Q", bb, 0x0C)[0]
                            major, minor, ftype = _st.unpack_from("<III", bb, 0x14)
                            root = _st.unpack_from("<I", bb, 0x24)[0]
                            bins = _st.unpack_from("<I", bb, 0x28)[0]
                            name = bb[0x30:0x70].decode("utf-16-le", "replace").split("\x00")[0]
                        except _st.error:
                            i += 4
                            continue
                        # 真 hive base block 的 major 是 1~5、ftype 0(primary)/1(log)；
                        # 随机字节碰巧含 'regf' 的话这两个字段会是天文数字，直接丢
                        if not (1 <= major <= 5 and ftype in (0, 1)):
                            i += 4
                            continue
                        ts = ""
                        if ft:
                            try:
                                ts = (_dt.datetime(1601, 1, 1) +
                                      _dt.timedelta(microseconds=ft / 10)).strftime("%Y-%m-%d %H:%M:%S")
                            except (ValueError, OverflowError):
                                ts = ""
                        off_abs = b0 + i
                        state = "已加载"
                        if seq1 != seq2:
                            state = "写入中（seq 不一致）"
                            name = "" if not all(32 <= ord(ch) < 127 or ch.isascii() for ch in name) else name
                        elif bins < 4096:
                            state = "未初始化"
                        elif not name:
                            state = "无名字"
                        hits.append({
                            "Offset(P)": "%#011x" % off_abs,
                            "Name": name or "(空)",
                            "Status": state,
                            "BinsSize": bins,
                            "Seq": "%d/%d" % (seq1, seq2),
                            "LastWrite": ts or "-",
                            "Ver": "%d.%d" % (major, minor),
                            "Type": "primary" if ftype == 0 else ("log" if ftype == 1 else str(ftype)),
                        })
                    i += 4
                tail = blob[-8:]
                off += len(buf)
    except OSError as exc:
        raise HTTPException(400, "读镜像失败：%s" % exc)
    # 已知 hive 按 hive 名的尾部匹配补全路径
    for h in hits:
        nm = h["Name"]
        for _phys, full in known.items():
            if not full:
                continue
            tail_name = full.split("\\")[-1]
            if tail_name and nm and tail_name.lower() in full.lower() and (
                    nm == full or full.endswith(nm) or nm in full):
                h["Name"] = full
                break
    order = {"已加载": 0, "无名字": 1, "未初始化": 2, "写入中（seq 不一致）": 3}
    hits.sort(key=lambda h: (order.get(h["Status"], 9), h["Offset(P)"]))
    valid = [h for h in hits if h["Status"] in ("已加载", "无名字")]
    return {"rows": hits, "valid": len(valid), "total": len(hits),
            "elapsed": round(time.time() - t0, 1), "image_mb": round(os.path.getsize(image) / 1048576, 1)}


@app.post("/api/codec")
def api_codec(payload: dict):
    """编解码 / 单向哈希。CTF 里 90% 的「这串是什么」都靠它。

    algo: base64 / base64url / base32 / hex / hexdump / url / html / rot13 /
          utf16le / utf16be / utf8 / md5 / sha1 / sha256 / ntlm / crc32
    mode: encode / decode（md5/sha1/sha256/ntlm/crc32 只有 encode 语义）
    """
    import base64 as _b64
    import binascii
    import hashlib
    import html as _html
    import urllib.parse as _up

    text = payload.get("text")
    if text is None:
        text = ""
    text = str(text)
    algo = str(payload.get("algo") or "base64").lower()
    mode = str(payload.get("mode") or "encode").lower()
    out = {"ok": True, "algo": algo, "mode": mode, "input_bytes": len(text.encode("utf-8", "replace"))}

    try:
        if algo == "base64":
            if mode == "decode":
                raw = _b64.b64decode(text + "=" * (-len(text) % 4), validate=False)
                out["bytes"] = len(raw)
                out["text"] = _try_text(raw)
                out["hex"] = raw[:256].hex()
            else:
                out["text"] = _b64.b64encode(text.encode("utf-8")).decode()
        elif algo == "base64url":
            if mode == "decode":
                raw = _b64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
                out["bytes"] = len(raw)
                out["text"] = _try_text(raw)
                out["hex"] = raw[:256].hex()
            else:
                out["text"] = _b64.urlsafe_b64encode(text.encode("utf-8")).decode()
        elif algo == "base32":
            if mode == "decode":
                raw = _b64.b32decode(text.upper() + "=" * (-len(text) % 8), casefold=True)
                out["bytes"] = len(raw)
                out["text"] = _try_text(raw)
                out["hex"] = raw[:256].hex()
            else:
                out["text"] = _b64.b32encode(text.encode("utf-8")).decode()
        elif algo in ("hex", "hexdump"):
            if mode == "decode":
                clean = "".join(ch for ch in text if ch in "0123456789abcdefABCDEF")
                if len(clean) % 2:
                    clean = clean[:-1]
                raw = bytes.fromhex(clean)
                out["bytes"] = len(raw)
                out["text"] = _try_text(raw)
                out["hex"] = raw[:256].hex()
            else:
                raw = text.encode("utf-8")
                out["text"] = raw.hex()
                if algo == "hexdump":
                    out["text"] = "\n".join(
                        "%08x  %s  %s" % (i, " ".join("%02x" % b for b in raw[i:i + 16]),
                                          "".join(chr(b) if 32 <= b < 127 else "." for b in raw[i:i + 16]))
                        for i in range(0, len(raw), 16))
        elif algo == "url":
            out["text"] = (_up.unquote(text) if mode == "decode" else _up.quote(text, safe=""))
        elif algo == "html":
            out["text"] = (_html.unescape(text) if mode == "decode" else _html.escape(text))
        elif algo == "rot13":
            import codecs
            out["text"] = codecs.encode(text, "rot13")
        elif algo in ("utf16le", "utf16be"):
            if mode == "decode":
                clean = "".join(ch for ch in text if ch in "0123456789abcdefABCDEF")
                # UTF-16 是 2 字节一个码元，hex 要用 4 个字符表示。
                # 不是 4 的倍数说明输入被截断了（常见：末尾少一个 00），
                # 直接按 4 对齐截短，否则 decode('utf-16-le') 会吐一个 U+FFFD。
                if len(clean) % 4:
                    clean = clean[:len(clean) // 4 * 4]
                raw = bytes.fromhex(clean)
                out["bytes"] = len(raw)
                enc = "utf-16-le" if algo == "utf16le" else "utf-16-be"
                try:
                    out["text"] = raw.decode(enc, "replace").rstrip("\x00")
                except Exception:  # noqa: BLE001
                    out["text"] = _try_text(raw)
                out["hex"] = raw[:256].hex()
            else:
                enc = "utf-16-le" if algo == "utf16le" else "utf-16-be"
                out["text"] = text.encode(enc).hex()
        elif algo in ("md5", "sha1", "sha256", "ntlm", "crc32"):
            raw = text.encode("utf-8")
            if algo == "ntlm":
                from core import crack as _C
                out["text"] = _C.ntlm(text)
            elif algo == "crc32":
                out["text"] = "%08x" % (binascii.crc32(raw) & 0xFFFFFFFF)
            else:
                out["text"] = hashlib.new(algo, raw).hexdigest()
        else:
            return {"ok": False, "error": "不认识的算法：%s" % algo}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc), "algo": algo, "mode": mode}
    return out


def _try_text(raw: bytes) -> str:
    """尽量把字节解成可读文本；解不出就给十六进制。"""
    if not raw:
        return ""
    for enc in ("utf-8", "utf-16-le", "gbk", "latin-1"):
        try:
            s = raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
        printable = sum(1 for ch in s if ch.isprintable() or ch in "\r\n\t")
        if printable >= len(s) * 0.85:
            return s
    return raw.hex()


@app.post("/api/lsa/decode")
def api_lsa_decode(payload: dict):
    """把 lsadump 的 Hex（或 Secrets 列）解成可读文本。"""
    from core import crack as C
    hexstr = payload.get("hex") or payload.get("secret") or ""
    return C.decode_lsa_secret(hexstr)


# ---------------- lsass 凭据提取（MemProcFS + pypykatz） ----------------
LSA_STATE: dict = {"running": False, "stage": "", "pct": 0, "error": None,
                   "result": None, "started": 0.0}
_LSA_LOCK = threading.Lock()


def _find_lsass_pid() -> tuple[int | None, list[dict]]:
    """从已解析的 pslist 里找 lsass。"""
    s = st()
    cands = []
    try:
        rows, _total = s.rows(None, None, 0, 4000, None, None, False)
    except Exception:  # noqa: BLE001
        return None, []
    for r in rows:
        plug = str(r.get("plugin") or "")
        if "pslist" not in plug.lower() and "psscan" not in plug.lower():
            continue
        raw = r.get("raw")
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except (TypeError, ValueError):
                continue
        if not isinstance(raw, dict):
            continue
        name = str(raw.get("Name") or raw.get("ImageFileName") or "")
        if not name.lower().startswith("lsass"):
            continue
        try:
            pid = int(raw.get("PID"))
        except (TypeError, ValueError):
            continue
        cands.append({"pid": pid, "name": name, "plugin": plug})
    return (cands[0]["pid"] if cands else None), cands


@app.get("/api/lsass/info")
def api_lsass_info():
    from core import lsa as L
    pid, cands = _find_lsass_pid()
    backend = st().get_meta("backend") or "vol3"
    return {
        "ok": True,
        "memprocfs": L.find_memprocfs(),
        "pypykatz": _has_pypykatz(),
        "image": STATE.get("image"),
        "backend": backend,
        "lsass_pid": pid,
        "candidates": cands[:5],
        "note": "Vol2 后端的老系统（XP/2003）wdigest 也有明文，但本功能按 Vol3 的模块列表构造 minidump",
    }


def _has_pypykatz() -> bool:
    try:
        import pypykatz  # noqa: F401
        return True
    except ImportError:
        return False


def _lsass_modules(pid: int) -> list[tuple[int, int, str]]:
    """用 Vol3 dlllist 拿 lsass 的模块（minidump 的 ModuleList 用）。"""
    import subprocess
    img = STATE.get("image")
    runner = STATE.get("runner")
    if not runner or not img:
        return []
    out: list[tuple[int, int, str]] = []
    try:
        text = runner.run_raw(["windows.dlllist", "--pid", str(pid)], timeout=300)
    except Exception:  # noqa: BLE001
        return []
    for line in (text or "").splitlines():
        parts = line.split("	")
        if len(parts) < 5:
            continue
        try:
            b = int(parts[2], 16)
            sz = int(parts[3], 16)
        except (ValueError, IndexError):
            continue
        nm = parts[4].strip()
        if nm:
            out.append((b, sz, nm))
    return out


@app.post("/api/lsass/extract")
def api_lsass_extract(payload: dict):
    from core import lsa as L
    with _LSA_LOCK:
        if LSA_STATE["running"]:
            raise HTTPException(409, "上一次提取还在进行")
        LSA_STATE.update({"running": True, "stage": "准备", "pct": 0,
                          "error": None, "result": None, "started": time.time()})
    image = STATE.get("image")
    if not image:
        LSA_STATE.update({"running": False, "error": "没有加载镜像（用 --db 模式无法提取）"})
        raise HTTPException(400, "没有镜像路径")
    pid = payload.get("pid")
    if not pid:
        found, _c = _find_lsass_pid()
        pid = found
    if not pid:
        LSA_STATE.update({"running": False, "error": "没在 pslist 里找到 lsass.exe"})
        raise HTTPException(400, "找不到 lsass 进程")
    pid = int(pid)
    workdir = os.path.join(EXTRACT, "lsass-%s" % time.strftime("%Y%m%d-%H%M%S"))
    mods = _lsass_modules(pid)

    def _progress(stage: str, pct: int):
        LSA_STATE.update({"stage": stage, "pct": pct})

    def _work():
        try:
            res = L.extract(image, pid, workdir, modules=mods, progress=_progress)
            LSA_STATE.update({"result": res, "running": False, "pct": 100,
                              "stage": "完成" if res.get("ok") else "失败",
                              "error": None if res.get("ok") else res.get("error")})
        except Exception as exc:  # noqa: BLE001
            LSA_STATE.update({"running": False, "error": "%s: %s" % (type(exc).__name__, exc),
                              "stage": "异常"})

    threading.Thread(target=_work, daemon=True).start()
    return {"ok": True, "pid": pid, "modules": len(mods), "workdir": workdir}


@app.get("/api/lsass/status")
def api_lsass_status():
    out = dict(LSA_STATE)
    out["elapsed"] = round(time.time() - LSA_STATE["started"], 1) if LSA_STATE.get("started") else 0
    return out


@app.get("/api/meta")
def api_meta():
    s = st()
    return {
        "image": STATE.get("image"),
        "image_size": s.get_meta("image_size"),
        "db": STATE.get("db"),
        "os": STATE.get("os"),
        "started": s.get_meta("started"),
        "rows_total": s.count(),
        "fts": bool(getattr(s, "fts", False)),
        "vol": getattr(STATE.get("runner"), "vol", None),
        "backend": s.get_meta("backend") or "vol3",
        "profile": s.get_meta("profile") or "",
        "version": VERSION,
    }


@app.get("/api/tabs")
def api_tabs():
    s = st()
    if (s.get_meta("backend") or "") == "vol2":
        _ensure_tree(s)          # pslist 跑完就补一份 pstree（幂等）
    counts = {r["tab"]: r["n"] for r in s.tabs_summary()}
    jobs = {j["plugin"]: j for j in s.jobs()}
    _backend = s.get_meta("backend") or "vol3"
    table = P.vol2_table() if _backend == "vol2" else P.plugin_table(STATE.get("os") or "windows")
    out = []
    for tab in P.tab_order(STATE.get("os") or "windows"):
        plist = []
        for plugin, (t, label, phase, args, desc) in table.items():
            if t != tab["id"]:
                continue
            j = jobs.get(plugin, {})
            plist.append({
                "plugin": plugin, "label": label, "phase": phase,
                "rows": s.count(plugin=plugin),
                "status": j.get("status", "pending"),
                "pct": j.get("pct", 0),
                "error": j.get("error"),
            })
        out.append({**tab, "rows": counts.get(tab["id"], 0), "plugins": plist})
    if find_memproc():
        out.append({"id": "fsview", "title": "文件系统", "phase": 9,
                    "desc": "MemProcFS 挂载视图（像资源管理器一样翻内存里的文件）",
                    "rows": 0, "plugins": []})
    return out


def _pid_name_map(s: Store) -> dict:
    """PID → 进程名（取自 pslist）。用于给只有 PID 的行补上进程名，不写库。"""
    cached = STATE.get("pidmap")
    if cached:
        return cached
    out: dict = {}
    try:
        rows, _ = s.rows(None, "pslist", 0, 5000, None, "id", False)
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
    except Exception:  # noqa: BLE001
        return {}
    if out:
        STATE["pidmap"] = out
    return out


@app.get("/api/rows")
def api_rows(tab: str | None = None, plugin: str | None = None,
             page: int = 0, size: int = 200, q: str | None = None,
             sort: str | None = None, desc: bool = False):
    s = st()
    size = max(1, min(size, 2000))
    rows, total = s.rows(tab, plugin, page, size, q, sort, desc)
    for r in rows:
        try:
            r["raw"] = json.loads(r["raw"]) if r["raw"] else {}
        except (TypeError, ValueError):
            r["raw"] = {}
    # hivescan 只给物理偏移（Vol2 就这样，13 行没名字）。用 hivelist 的 Physical→Name
    # 反查一下，把已加载的标出名字、没名字的标成「已卸载/残留」，不然这标签看着像没数据。
    if rows and plugin and plugin.startswith("hivescan"):
        try:
            hrows, _ = s.rows("registry", "hivelist", 0, 200, None, "id", False)
            name_by_phys = {}
            for hr in hrows:
                try:
                    o = json.loads(hr["raw"]) if isinstance(hr.get("raw"), str) else (hr.get("raw") or {})
                except (TypeError, ValueError):
                    continue
                ph = o.get("Physical")
                if ph is None:
                    continue
                try:
                    key = int(str(ph), 0)
                except (TypeError, ValueError):
                    continue
                name_by_phys[key] = o.get("Name") or ""
            for r in rows:
                o = r.get("raw") or {}
                po = o.get("Offset(P)")
                if po is None:
                    continue
                try:
                    key = int(str(po), 0)
                except (TypeError, ValueError):
                    continue
                nm = name_by_phys.get(key)
                if nm is None:
                    o["Name"] = ""
                    o["Status"] = "已卸载 / 内存残留"
                elif not nm or nm == "[no name]":
                    o["Name"] = nm or ""
                    o["Status"] = "已加载（无名字）"
                else:
                    o["Name"] = nm
                    o["Status"] = "已加载"
        except Exception:  # noqa: BLE001
            pass

    # lsadump 的 Data 是一串 hex（LSA secret 的原始字节，Vol2 原样吐出来）。
    # 不额外点按钮就该看到明文，这里直接解一次塞进同一行，前端会多出一列「Decoded」。
    for r in rows:
        raw = r.get("raw") or {}
        data = raw.get("Data")
        if isinstance(data, str) and len(data) >= 16 and raw.get("Item"):
            try:
                from core import crack as _C
                d = _C.decode_lsa_secret(data)
                if d.get("text"):
                    raw["Decoded"] = d["text"]
                elif d.get("body_bytes"):
                    raw["Decoded"] = "（%d 字节二进制，需 %s 解密）" % (
                        d["body_bytes"], raw.get("Item") or "对应算法")
            except Exception:  # noqa: BLE001
                pass
    # 网络 / 注入 / 杂项的行只有 PID，补上进程名（不改库，只在返回时拼）
    if rows and "PID" in (rows[0].get("raw") or {}) and not {"Name", "Process"} & set(rows[0]["raw"]):
        pm = _pid_name_map(s)
        if pm:
            for r in rows:
                try:
                    name = pm.get(int(r["raw"].get("PID")))
                except (TypeError, ValueError):
                    continue
                if name:
                    r["raw"]["Process"] = name
    return {"rows": rows, "total": total, "page": page, "size": size}


@app.get("/api/row/{rid}")
def api_row(rid: int):
    s = st()
    obj = s.get_raw(rid)
    if obj is None:
        raise HTTPException(404, "no such row")
    return obj


@app.get("/api/search")
def api_search(q: str = Query(..., min_length=1), limit: int = 300, tabs: str | None = None):
    s = st()
    tl = [t for t in (tabs or "").split(",") if t]
    rows = s.search(q, limit=max(1, min(limit, 2000)), tabs=tl or None)
    for r in rows:
        try:
            r["raw"] = json.loads(r["raw"]) if r["raw"] else {}
        except (TypeError, ValueError):
            r["raw"] = {}
        r.pop("text", None)
    return {"q": q, "count": len(rows), "rows": rows,
            "engine": "fts5-trigram" if (getattr(s, "fts", False) and len(q) >= 3) else "like"}


@app.get("/api/jobs")
def api_jobs():
    try:
        _s = st()
        if (_s.get_meta("backend") or "") == "vol2":
            _ensure_tree(_s)
    except Exception:  # noqa: BLE001
        pass
    s = st()
    jm = STATE.get("jobs")
    data = jm.status() if jm else {"jobs": s.jobs(), "running": []}
    data["rows_total"] = s.count()
    data["symbol_error"] = s.get_meta("symbol_error")
    data["os_name"] = s.get_meta("os") or "windows"
    data["backend"] = s.get_meta("backend") or "vol3"
    data["profile"] = s.get_meta("profile") or ""
    return data


@app.post("/api/parse")
def api_parse(phase: int = 1):
    jm = STATE.get("jobs")
    if not jm:
        raise HTTPException(503, "未初始化")
    started = jm.start_phase(phase)
    return {"started": started, "count": len(started)}


@app.post("/api/plugin/{plugin}/run")
def api_run_plugin(plugin: str, extra: str | None = None):
    jm = STATE.get("jobs")
    if not jm:
        raise HTTPException(503, "未初始化")
    args = [a for a in (extra or "").split() if a]
    ok = jm.start(plugin, args)
    if not ok:
        raise HTTPException(400, "插件不在白名单或已在运行")
    return {"ok": True, "plugin": plugin}


@app.post("/api/deepsearch")
def api_deepsearch(q: str, max_hits: int = 500):
    s = st()
    jm = STATE.get("jobs")
    image = STATE.get("image")
    if not image or not jm:
        raise HTTPException(503, "未初始化")
    if jm.is_running("deepsearch"):
        raise HTTPException(409, "已有深挖任务在运行")
    cancel = threading.Event()
    STATE["deep_cancel"] = cancel

    def work():
        s.job_start("deepsearch", "deepsearch", "原始镜像关键字扫描")
        try:
            hits = S.scan(image, q, on_progress=lambda p: s.job_progress("deepsearch", p),
                          cancel=cancel, max_hits=max_hits)
            n = s.replace_plugin_rows("deepsearch", "deepsearch", hits)
            s.job_end("deepsearch", "done", n)
        except Exception as exc:  # noqa: BLE001
            s.job_end("deepsearch", "error", 0, str(exc)[:1000])

    threading.Thread(target=work, daemon=True, name="deepsearch").start()
    return {"ok": True, "q": q}


@app.post("/api/deepsearch/stop")
def api_deepsearch_stop():
    ev = STATE.get("deep_cancel")
    if ev:
        ev.set()
    return {"ok": True}


@app.get("/api/export")
def api_export(plugin: str):
    s = st()
    rows, _ = s.rows(None, plugin, 0, 200000, None, "id", False)
    buf = io.StringIO()
    writer = None
    for r in rows:
        try:
            obj = json.loads(r["raw"]) if r["raw"] else {}
        except (TypeError, ValueError):
            obj = {}
        if writer is None:
            writer = csv.DictWriter(buf, fieldnames=list(obj.keys()) or ["raw"])
            writer.writeheader()
        writer.writerow({k: v for k, v in obj.items() if k in writer.fieldnames})
    buf.seek(0)
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="{plugin}.csv"'})


_MOJIBAKE = ("锟", "\ufffd", "烫烫", "屯屯")


def _dump_label(name: str) -> str:
    """展示用文件名：检出 GBK 乱码时加一句说明，真实文件名不动。"""
    if any(m in name for m in _MOJIBAKE):
        return name + "  ⚠ 原文件名乱码（Vol2 用 GBK 写名字的副作用）"
    return name


@app.post("/api/dumpfile")
def api_dumpfile(physaddr: str | None = None, virtaddr: str | None = None,
                 pid: int | None = None, label: str | None = None,
                 physaddrs: str | None = None):
    """把单个文件对象 dump 出来（同步，几秒），返回落地的文件名列表。

    filescan 的 Offset 是物理地址 → 传 physaddr；
    malfind / 进程内存是虚拟地址 → 传 virtaddr（可带 pid）。
    """
    multi = [a.strip() for a in (physaddrs or "").split(",") if a.strip()]
    if not multi and physaddr:
        multi = [physaddr.strip()]
    if not (multi or virtaddr or pid):
        raise HTTPException(400, "需要 physaddr / virtaddr / pid 之一")

    stamp = time.strftime("%Y%m%d-%H%M%S")
    sub = "dump-" + stamp
    outdir = os.path.join(EXTRACT, sub)
    os.makedirs(outdir, exist_ok=True)   # Vol3 的 -o 不会自己创建目录

    backend = st().get_meta("backend") or "vol3"
    if backend == "vol2":
        r2 = STATE.get("vol2_runner")
        if not r2 or not multi:
            raise HTTPException(400, "Vol2 后端只支持按物理地址 dump（physaddr / physaddrs）")
        res2 = r2.dump_files(multi[:200], outdir)   # Vol2 的 -Q 接受逗号分隔")
        files = []
        for name in sorted(os.listdir(outdir)):
            p = os.path.join(outdir, name)
            if os.path.isfile(p):
                files.append({
                    "name": name,
                    "label": _dump_label(name),
                    "size": os.path.getsize(p),
                    "rel": sub + "/" + name,
                    "kind": "data" if name.endswith(".dat") else "image",
                })
        return {"ok": bool(files), "target": label or ",".join(multi[:3]), "dir": outdir,
                "count": len(files), "files": files, "rc": res2.get("rc"),
                "log": ((res2.get("stderr") or "") + (res2.get("stdout") or "")).strip()[-1200:]}

    runner = STATE.get("runner")
    if not runner:
        raise HTTPException(503, "未初始化")

    extra: list[str] = []
    if pid:
        extra += ["--pid", str(pid)]
    if multi:
        extra += ["--physaddr"] + multi[:200]   # Vol3 是 nargs，空格分隔多个
    if virtaddr:
        extra += ["--virtaddr", virtaddr]

    try:
        res = runner.run("windows.dumpfiles", extra, timeout=900,
                         global_args=["-o", outdir])
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(500, f"dump 执行失败：{exc}") from exc

    files = []
    for name in sorted(os.listdir(outdir)):
        p = os.path.join(outdir, name)
        if os.path.isfile(p):
            files.append({
                "name": name,
                "label": _dump_label(name),
                "size": os.path.getsize(p),
                "rel": sub + "/" + name,
                "kind": "data" if name.endswith(".dat") else "image",
            })
    return {
        "ok": bool(files),
        "target": label or (multi[0] if multi else virtaddr) or "",
        "dir": outdir,
        "count": len(files),
        "files": files,
        "rc": res.get("rc"),
        "log": (res.get("stderr") or "")[-1200:],
    }


@app.get("/api/dump/download")
def api_dump_download(rel: str):
    """下载 dump 出来的文件（限制在 extract 目录内，防目录穿越）。"""
    root = os.path.abspath(EXTRACT)
    path = os.path.abspath(os.path.join(root, rel))
    if not path.startswith(root + os.sep) or not os.path.isfile(path):
        raise HTTPException(404, "文件不存在")
    from fastapi.responses import FileResponse
    return FileResponse(path, filename=os.path.basename(path))


@app.post("/api/dumpfiles")
def api_dumpfiles(pid: int | None = None, virtaddr: str | None = None):
    """按 PID 或虚拟地址把文件内容导出到 extract/，返回落地目录。"""
    jm = STATE.get("jobs")
    if not jm:
        raise HTTPException(503, "未初始化")
    args = ["-o", EXTRACT]
    if pid:
        args += ["--pid", str(pid)]
    if virtaddr:
        args += ["--virtaddr", virtaddr]
    if not pid and not virtaddr:
        raise HTTPException(400, "需要 pid 或 virtaddr")
    ok = jm.start("windows.dumpfiles", args)
    if not ok:
        raise HTTPException(400, "dumpfiles 已在运行")
    return {"ok": True, "outdir": EXTRACT}



# ---------------- MemProcFS 挂载视图 ----------------
def _mounter() -> MemProcMounter:
    m = STATE.get("mounter")
    if m is None:
        if not STATE.get("image"):
            raise HTTPException(503, "未加载镜像")
        m = MemProcMounter(STATE["image"])
        STATE["mounter"] = m
    return m


@app.get("/api/mount/status")
def api_mount_status():
    if not find_memproc():
        return {"available": False, "mounted": False,
                "error": "未找到 MemProcFS.exe（可设环境变量 MEMFORGE_MEMPROCFS）"}
    m = STATE.get("mounter")
    return m.status() if m else {"available": True, "mounted": False}


@app.post("/api/mount")
def api_mount(forensic: int = 0, wait: int = 90):
    try:
        return _mounter().start(wait=max(10, min(wait, 300)))
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(500, str(exc)) from exc


@app.post("/api/mount/stop")
def api_mount_stop():
    m = STATE.get("mounter")
    return m.stop() if m else {"ok": True}


@app.get("/api/mount/list")
def api_mount_list(path: str = ""):
    return _mounter().listdir(path)


@app.get("/api/mount/read")
def api_mount_read(path: str, max_bytes: int = 262144):
    r = _mounter().read(path, max_bytes=max(1024, min(max_bytes, 8 * 1024 * 1024)))
    if isinstance(r, dict) and r.get("ok") is False:
        raise HTTPException(400, r.get("error", "读取失败"))
    data = r["data"]
    name = r["name"]
    is_text = b"\x00" not in data[:4096]
    if is_text:
        return {"ok": True, "name": name, "size": r["size"], "truncated": r["truncated"],
                "text": data.decode("utf-8", "replace")}
    return Response(content=data, media_type="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})

@app.get("/api/extract")
def api_extract():
    items = []
    if os.path.isdir(EXTRACT):
        for n in sorted(os.listdir(EXTRACT)):
            p = os.path.join(EXTRACT, n)
            if os.path.isfile(p):
                items.append({"name": n, "size": os.path.getsize(p)})
    return {"dir": EXTRACT, "files": items}


@app.get("/")
def index():
    return FileResponse(os.path.join(WEB, "index.html"))


app.mount("/static", StaticFiles(directory=WEB), name="static")


def _pick_image_dialog() -> str | None:
    """Windows 原生「打开文件」对话框（ctypes 调 comdlg32，不依赖 tkinter）。"""
    try:
        import ctypes
        from ctypes import wintypes
    except Exception as exc:  # noqa: BLE001
        _startup_log("dialog import failed: %r" % (exc,))
        return None

    class OPENFILENAMEW(ctypes.Structure):
        _fields_ = [
            ("lStructSize", wintypes.DWORD),
            ("hwndOwner", wintypes.HWND),
            ("hInstance", wintypes.HINSTANCE),   # 官方文档写「保留不用」，但结构里有，缺它 sizeof 差 8
            ("lpstrFilter", wintypes.LPCWSTR),
            ("lpstrCustomFilter", wintypes.LPWSTR),
            ("nMaxCustFilter", wintypes.DWORD),
            ("nFilterIndex", wintypes.DWORD),
            ("lpstrFile", wintypes.LPWSTR),
            ("nMaxFile", wintypes.DWORD),
            ("lpstrFileTitle", wintypes.LPWSTR),
            ("nMaxFileTitle", wintypes.DWORD),
            ("lpstrInitialDir", wintypes.LPCWSTR),
            ("lpstrTitle", wintypes.LPCWSTR),
            ("Flags", wintypes.DWORD),
            ("nFileOffset", wintypes.WORD),
            ("nFileExtension", wintypes.WORD),
            ("lpstrDefExt", wintypes.LPCWSTR),
            ("lCustData", wintypes.LPARAM),
            ("lpfnHook", wintypes.LPVOID),
            ("lpTemplateName", wintypes.LPCWSTR),
            ("pvReserved", wintypes.LPVOID),
            ("dwReserved", wintypes.DWORD),
            ("FlagsEx", wintypes.DWORD),
        ]

    buf = ctypes.create_unicode_buffer(32768)
    ofn = OPENFILENAMEW()
    ofn.lStructSize = ctypes.sizeof(OPENFILENAMEW)
    flt = ctypes.create_unicode_buffer(
        "内存镜像\0*.vmem;*.raw;*.dmp;*.lime;*.mem;*.vmsn;*.bin;*.img\0"
        "所有文件\0*.*\0\0", 512)
    ofn.lpstrFilter = ctypes.cast(flt, wintypes.LPCWSTR)
    ofn.lpstrFile = ctypes.cast(buf, wintypes.LPWSTR)
    ofn.nMaxFile = 32768
    ofn.lpstrTitle = "MemForge · 选择要分析的内存镜像"
    home = os.path.expanduser("~")
    ofn.lpstrInitialDir = os.path.join(home, "Downloads") if os.path.isdir(
        os.path.join(home, "Downloads")) else home
    # FILEMUSTEXIST | PATHMUSTEXIST | EXPLORER | NOCHANGEDIR
    ofn.Flags = 0x00001000 | 0x00000800 | 0x00080000 | 0x00000008
    try:
        ok = ctypes.windll.comdlg32.GetOpenFileNameW(ctypes.byref(ofn))
    except Exception as exc:  # noqa: BLE001
        _startup_log("dialog exception: %r" % (exc,))
        return None
    if not ok:
        try:
            err = ctypes.windll.comdlg32.CommDlgExtendedError() & 0xFFFFFFFF
        except Exception:  # noqa: BLE001
            err = 0xFFFFFFFF
        _startup_log("dialog cancelled/failed: CommDlgExtendedError=0x%08x struct=%d bytes"
                     % (err, ctypes.sizeof(OPENFILENAMEW)))
        return None
    _startup_log("dialog picked: " + buf.value)
    return buf.value if buf.value else None


def _alert(msg: str) -> None:
    try:
        import ctypes
        ctypes.windll.user32.MessageBoxW(None, msg, "MemForge", 0x40)
    except Exception:  # noqa: BLE001
        print(msg, flush=True)


def _open_browser(url: str) -> bool:
    """优先 os.startfile（ShellExecute → 系统默认浏览器），失败再退 webbrowser。"""
    try:
        os.startfile(url)  # noqa: S606  (Windows only)
        return True
    except Exception:  # noqa: BLE001
        pass
    try:
        import webbrowser
        return bool(webbrowser.open(url))
    except Exception:  # noqa: BLE001
        return False


def main() -> None:
    argv = list(sys.argv[1:])
    _startup_log("start argv=%r frozen=%s" % (argv, bool(getattr(sys, "frozen", False))))

    # 支持把镜像文件直接拖到 exe 图标上：第一个非选项参数且文件存在 → 当镜像
    dropped = None
    if argv and not argv[0].startswith("-") and os.path.isfile(argv[0]):
        dropped = argv[0]
        argv = argv[1:]

    ap = argparse.ArgumentParser(description="MemForge 内存镜像取证分析工具")
    ap.add_argument("--image", help="内存镜像路径（.vmem/.raw/.dmp/.lime）")
    ap.add_argument("--db", help="复用已解析的 .db（可省略 --image）")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--workers", type=int, default=6, help="并发跑 Vol3 插件的进程数")
    ap.add_argument("--vol", default=None, help="vol.exe 路径（默认自动探测）")
    ap.add_argument("--vol2", action="store_true",
                    help="强制用 Volatility 2 后端（.vmem 缺 .vmss 元数据时 Vol3 会读出 0 个进程）")
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--autostart", type=int, default=1, help="启动后自动跑 phase1；0=不跑")
    ap.add_argument("--data", default=None, help="数据目录（默认 %%LOCALAPPDATA%%\\MemForge）")
    args = ap.parse_args(argv)

    image = args.image or dropped
    if not image and not args.db:
        print("[MemForge] 没有指定镜像，弹出文件选择框…", flush=True)
        image = _pick_image_dialog()
        if not image:
            _startup_log("no image selected -> show help and exit")
            _alert("没有选择内存镜像，无法启动。\n\n"
                   "两种用法：\n"
                   "1) 把 .vmem / .raw / .dmp / .img 文件直接拖到 MemForge.exe 图标上\n"
                   "2) 命令行：MemForge.exe --image \"镜像路径\"\n\n"
                   "（详细日志见 %LOCALAPPDATA%\\MemForge\\startup.log）")
            print("[MemForge] 已取消，退出。", flush=True)
            return

    if args.data:
        global DATA, EXTRACT
        DATA = os.path.join(args.data, "data")
        EXTRACT = os.path.join(args.data, "extract")
    init_state(image, args.db, args.workers, args.vol)
    if args.autostart and STATE.get("jobs"):
        if args.vol2:
            threading.Thread(target=_force_vol2_start, args=(STATE["store"],),
                             daemon=True, name="vol2-start").start()
        else:
            # 先单个跑 info 探符号，成功后才铺开 phase1（见 _symbol_gate）
            STATE["jobs"].start("windows.info")
            threading.Thread(target=_symbol_gate, args=(STATE["jobs"], STATE["store"]),
                             daemon=True, name="symbol-gate").start()

    import uvicorn
    url = f"http://{args.host}:{args.port}/"
    print(f"[MemForge] {url}", flush=True)
    print(f"[MemForge] image={STATE.get('image')}", flush=True)
    print(f"[MemForge] db={STATE.get('db')}", flush=True)

    if not args.no_browser:
        def _go():
            if not _open_browser(url):
                _alert(f"MemForge 已启动，但没找到默认浏览器。\n\n请手动打开：\n{url}")
        threading.Timer(1.5, _go).start()

    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
