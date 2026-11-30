r"""从内存镜像里提取 lsass 凭据（wdigest 明文 / MSV 哈希）。

为什么不用现成的：
- Volatility 2 standalone 没有 mimikatz 插件（报 "You must specify something to do"）。
- Volatility 3 的 windows.memmap --dump 只覆盖进程的低地址段（1 GB 镜像只出 277 MB，
  lsass.exe 在 0xffee0000、wdigest 在 0x7fefd090000 都越界），拿去包 minidump 会让
  mimikatz 直接 0xC0000005。
- MemProcFS 自带的 minidump 模块只有 readme，5.19.5 里没有可用的 .dmp 产出。

走通的路：
  MemProcFS 挂载  →  Q:\pid\<pid>\vmemd\ 的带 VA 段文件（实测 3322 个 / 510 MB）
  →  按 VA 升序拼成多段 MINIDUMP_MEMORY_DESCRIPTOR64
  →  pypykatz 解析（同一份 dump 上 1.9 秒出明文，mimikatz 2.2.0 反而 AV 崩溃）
"""
from __future__ import annotations

import os
import re
import shutil
import struct
import subprocess
import sys
import time

MEMPROCFS_CANDIDATES = [
    os.environ.get("MEMFORGE_MEMPROCFS", ""),
    r"D:\tools\MemProcFS\MemProcFS.exe",
    r"D:\tools\memprocfs\MemProcFS.exe",
    r"C:\Tools\MemProcFS\MemProcFS.exe",
    r"C:\Tools\MemProcFS\MemProcFS.exe",
]


def _clean_env() -> dict:
    """给外部程序（MemProcFS）用的干净环境。

    打包成 exe 后 PyInstaller 会往环境里塞 PYTHONHOME / PYTHONPATH / _MEIPASS*，
    MemProcFS 内嵌的 Python 会照单全收，然后 Fatal error: Failed to import encodings module。
    源码模式没有这些变量，所以只有打包后才复现 —— 这个坑很容易漏。
    """
    e = dict(os.environ)
    for k in list(e):
        ku = k.upper()
        if ku.startswith("PYTHON") or ku in ("_MEIPASS", "_MEIPASS2", "__PYVENV_LAUNCHER__"):
            e.pop(k, None)
    return e


def find_memprocfs() -> str | None:
    for p in MEMPROCFS_CANDIDATES:
        if p and os.path.isfile(p):
            return p
    exe = shutil.which("MemProcFS.exe") or shutil.which("MemProcFS")
    return exe


def _free_drive() -> str:
    for letter in "RSTUVWXYZ":
        if not os.path.exists(letter + ":\\"):
            return letter + ":"
    return "Q:"


def _wait_dir(path: str, timeout: float = 90.0, step: float = 1.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            os.listdir(path)
            return True
        except OSError:
            time.sleep(step)
    return False


def modules_from_dlllist(image: str, pid: int) -> list[tuple[int, int, str]]:
    """用 vol3 windows.dlllist 拿模块（minidump 的 ModuleList）。

    实测必需：没有 ModuleList，pypykatz 内部 sess.modules 为 None，
    解析到一半抛 AttributeError: 'NoneType' object has no attribute 'modules'。
    """
    try:
        from core.volwrap import find_vol
    except ImportError:
        return []
    vol = find_vol()
    if not vol:
        return []
    cmd = [vol]
    if getattr(sys, "frozen", False):
        # 打包后 exe 自身充当 Vol3 引擎，必须走 --vol-worker 分支
        cmd.append("--vol-worker")
    cmd += ["-q", "-f", image, "windows.dlllist", "--pid", str(pid)]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=300)
    except (OSError, subprocess.TimeoutExpired):
        return []
    text = (r.stdout or b"").decode("utf-8", "replace")
    out = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 5:
            continue
        try:
            base_ = int(parts[2], 16)
            size_ = int(parts[3], 16)
        except (ValueError, IndexError):
            continue
        name = parts[4].strip()
        if name:
            out.append((base_, size_, name))
    return out


def _open_vmm(image_path: str, memprocfs_exe: str):
    """用 MemProcFS 的 Python bindings 直接读内存 —— 不需要 Dokan 挂载。

    挂载这条路要求 dokan2 服务健康，而它一旦卡进 STOP_PENDING 就只能重启，
    还会拖垮整个文件系统。bindings 走 vmm.dll，完全绕开驱动。
    """
    mp_dir = os.path.dirname(os.path.abspath(memprocfs_exe))
    if mp_dir not in sys.path:
        sys.path.insert(0, mp_dir)
    if hasattr(os, "add_dll_directory"):
        try:
            os.add_dll_directory(mp_dir)
        except OSError:
            pass
    cwd = os.getcwd()
    try:
        os.chdir(mp_dir)          # vmm.dll 依赖同目录的 leechcore.dll
        import memprocfs
        return memprocfs.Vmm(["-device", image_path, "-disable-python"])
    finally:
        try:
            os.chdir(cwd)
        except OSError:
            pass


def _segments_from_vmm(vmm, pid: int, progress=None) -> list[tuple[int, bytes]]:
    """遍历进程 VAD，逐块读可读内存。

    实测 1.dmp 的 lsass：115 个 VAD → 3876 段 / 19 MB，0.7 秒；
    挂载 vmemd 那条路是 3322 段 / 510 MB / 14 秒，同一份数据。
    """
    proc = None
    for p in vmm.process_list():
        try:
            if int(p.pid) == int(pid):
                proc = p
                break
        except (TypeError, ValueError):
            continue
    if proc is None:
        raise ValueError("进程 %d 不存在" % pid)

    segs: list[tuple[int, bytes]] = []
    for v in proc.maps.vad():
        try:
            start = int(v["start"])
            end = int(v["end"])
        except (KeyError, TypeError, ValueError):
            continue
        size = end - start + 1
        if size <= 0 or size > 0x40000000:
            continue
        off = 0
        while off < size:
            chunk = min(0x100000, size - off)
            block = None
            try:
                data = proc.memory.read(start + off, chunk)
                if data and len(data) == chunk:
                    block = [(start + off, data)]
            except Exception:  # noqa: BLE001
                block = None
            if block is None:
                # 大块失败就退到 4KB 页级重试，能捞多少捞多少
                block = []
                for i in range(0, chunk, 0x1000):
                    try:
                        d = proc.memory.read(start + off + i, 0x1000)
                        if d and len(d) == 0x1000:
                            block.append((start + off + i, d))
                    except Exception:  # noqa: BLE001
                        pass
            segs.extend(block)
            off += chunk
    segs.sort(key=lambda s: s[0])
    return segs


def _segments_from_vmemd(vmemd_dir: str) -> list[tuple[int, bytes]]:
    """读 vmemd 目录：文件名形如 0x<VA>.vvmem 或 0x<VA>-描述.vvmem。"""
    out = []
    for name in os.listdir(vmemd_dir):
        m = re.match(r"(0x[0-9a-fA-F]+)", name)
        if not m:
            continue
        va = int(m.group(1), 16)
        try:
            with open(os.path.join(vmemd_dir, name), "rb") as fh:
                data = fh.read()
        except OSError:
            continue
        if data:
            out.append((va, data))
    out.sort(key=lambda x: x[0])
    return out


def build_minidump(segs: list[tuple[int, bytes]], modules: list[tuple[int, int, str]],
                   out_path: str, arch: int = 9, version=(6, 1, 7601)) -> dict:
    """拼一个 minimikatz / pypykatz 能吃的 minidump。

    segs 必须按 VA 升序（调用方保证）；modules 是 (基址, 大小, 名称)。
    """
    if not segs:
        raise ValueError("没有可用的内存段")
    names = [m[2] for m in modules]
    nb = b""
    offs = []
    for t in names:
        offs.append(len(nb))
        b = t.encode("utf-16-le")
        nb += struct.pack("<I", len(b)) + b + b"\x00\x00"

    SYS = 56
    MOD_HDR = 4
    MOD_ENT = 108
    nseg = len(segs)
    has_mod = len(modules) > 0

    nstreams = 3 if has_mod else 2
    RVA_DIR = 32
    RVA_SYS = RVA_DIR + nstreams * 12
    RVA_MOD = RVA_SYS + SYS
    MOD_BYTES = (MOD_HDR + MOD_ENT * len(modules)) if has_mod else 0
    RVA_MEM = RVA_MOD + MOD_BYTES
    MEM_HDR = 16 + 16 * nseg
    RVA_NAMES = RVA_MEM + MEM_HDR
    RVA_DATA = RVA_NAMES + len(nb)

    with open(out_path, "wb") as fh:
        fh.write(struct.pack("<IIIIIIQ", 0x504D444D, 0x0000A793, nstreams, RVA_DIR, 0, 0, 0))
        fh.write(struct.pack("<III", 7, SYS, RVA_SYS))
        if has_mod:
            fh.write(struct.pack("<III", 4, MOD_BYTES, RVA_MOD))
        fh.write(struct.pack("<III", 9, MEM_HDR, RVA_MEM))

        # MINIDUMP_SYSTEM_INFO
        fh.write(struct.pack("<HHHBB", arch, 6, 0x3A09, 1, 1))
        fh.write(struct.pack("<IIII", version[0], version[1], version[2], 2))
        fh.write(struct.pack("<I", 0))
        fh.write(struct.pack("<HH", 0, 0))
        fh.write(b"\x00" * 24)

        if has_mod:
            fh.write(struct.pack("<I", len(modules)))
            for i, (mbase, msize, _n) in enumerate(modules):
                fh.write(struct.pack("<QIIII", mbase, msize, 0, 0, RVA_NAMES + offs[i]))
                fh.write(b"\x00" * 52)
                fh.write(struct.pack("<II", 0, 0))
                fh.write(struct.pack("<II", 0, 0))
                fh.write(struct.pack("<QQ", 0, 0))

        fh.write(struct.pack("<QQ", nseg, RVA_DATA))
        for va, d in segs:
            fh.write(struct.pack("<QQ", va, len(d)))
        fh.write(nb)
        for _va, d in segs:
            fh.write(d)

    return {
        "path": out_path,
        "bytes": os.path.getsize(out_path),
        "segments": nseg,
        "modules": len(modules),
    }


def parse_with_pypykatz(dmp_path: str) -> list[dict]:
    """用 pypykatz 解析 minidump，拍平成 [{domain,user,package,kind,value}]。"""
    from pypykatz.pypykatz import pypykatz

    mimi = pypykatz.parse_minidump_file(dmp_path)
    rows: list[dict] = []
    seen = set()
    errors = 0
    for _luid, sess in mimi.logon_sessions.items():
        # to_row() 是 generator，异常在 for 里才抛（某些 session 的 modules 为 None），
        # 所以必须把整个遍历包进 try，否则一个坏 session 会毁掉全部结果。
        try:
            for row in sess.to_row():
                if len(row) < 10:
                    continue
                pkg = str(row[1] or "")
                domain = str(row[6] or "")
                user = str(row[7] or "")
                kind = str(row[8] or "")
                value = row[9]
                if value in (None, "", "None"):
                    continue
                key = (domain, user, kind, str(value))
                if key in seen:
                    continue
                seen.add(key)
                rows.append({"domain": domain, "user": user, "package": pkg,
                             "kind": kind, "value": str(value)})
        except Exception:  # noqa: BLE001
            errors += 1
            continue
    return rows


def summarize(rows: list[dict]) -> list[dict]:
    """按用户聚合：明文 / NT / LM / sha1 各取一条。"""
    order: list[str] = []
    bucket: dict[str, dict] = {}
    for r in rows:
        key = r["domain"] + "\\" + r["user"] if r["domain"] else r["user"]
        if key not in bucket:
            bucket[key] = {"who": key, "domain": r["domain"], "user": r["user"],
                           "plain": None, "nt": None, "lm": None, "sha1": None,
                           "sources": set()}
            order.append(key)
        b = bucket[key]
        b["sources"].add(r["package"])
        k = r["kind"].lower()
        if k in ("plaintext", "password") and not b["plain"]:
            b["plain"] = r["value"]
        elif k == "nt" and not b["nt"]:
            b["nt"] = r["value"]
        elif k == "lm" and not b["lm"]:
            b["lm"] = r["value"]
        elif k == "sha1" and not b["sha1"]:
            b["sha1"] = r["value"]
    out = []
    for key in order:
        b = bucket[key]
        b["sources"] = sorted(b["sources"])
        out.append(b)
    # 有明文的排前面
    out.sort(key=lambda x: (0 if x["plain"] else 1, x["who"]))
    return out


def extract(image_path: str, pid: int, workdir: str, modules: list[tuple[int, int, str]] | None = None,
            progress=None) -> dict:
    """完整流程：挂载 → 读段 → 构造 minidump → pypykatz 解析。

    progress(stage: str, pct: int) 可选。
    """
    def step(stage, pct):
        if progress:
            try:
                progress(stage, pct)
            except Exception:  # noqa: BLE001
                pass

    memprocfs = find_memprocfs()
    if not memprocfs:
        return {"ok": False, "error": "没找到 MemProcFS.exe（可设环境变量 MEMFORGE_MEMPROCFS）"}
    try:
        import pypykatz  # noqa: F401
    except ImportError:
        return {"ok": False, "error": "没装 pypykatz（pip install pypykatz）"}

    os.makedirs(workdir, exist_ok=True)
    if not modules:
        modules = modules_from_dlllist(image_path, pid)
        if not modules:
            return {"ok": False,
                    "error": "拿不到 lsass 的模块列表（windows.dlllist 失败或为空）；"
                             "没有 ModuleList 的 minidump 会让 pypykatz 解析崩"}

    # 直接走 vmm.dll（MemProcFS 的 Python bindings）：不需要 Dokan 挂载，
    # dokan2 卡死也不影响。实测比挂载路径快 7 倍（3s vs 21s），内存段小 27 倍。
    step("打开内存镜像", 5)
    vmm = _open_vmm(image_path, memprocfs)
    try:
        step("读取进程内存段", 25)
        try:
            segs = _segments_from_vmm(vmm, pid, progress)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": "读进程内存失败：%s: %s" % (type(exc).__name__, exc),
                    "stage": "read"}
        if not segs:
            return {"ok": False, "error": "没读到任何可用的内存段", "stage": "read"}

        step("构造 minidump", 65)
        dmp = os.path.join(workdir, "lsass-%d.dmp" % pid)
        info = build_minidump(segs, modules or [], dmp)

        step("解析凭据", 85)
        rows = parse_with_pypykatz(dmp)
        creds = summarize(rows)
        step("完成", 100)
        return {
            "ok": True,
            "pid": pid,
            "dump": dmp,
            "dump_mb": round(info["bytes"] / 1048576, 1),
            "segments": info["segments"],
            "modules": info["modules"],
            "rows": len(rows),
            "creds": creds,
            "plain_count": sum(1 for c in creds if c["plain"]),
        }
    finally:
        try:
            vmm.close()
        except Exception:  # noqa: BLE001
            pass
