"""哈希爆破 / LSA 机密解码。

不依赖 hashcat：内置一份精简字典 + 纯 Python MD4（实测 43k hash/s 单线程）。
算力有限，字典超过百万级建议改用 hashcat（NTLM = -m 1000）。
"""
from __future__ import annotations

import gzip
import os
import shutil
import struct
import subprocess
import tempfile
import time
import uuid

EMPTY_LM = "aad3b435b51404eeaad3b435b51404ee"


# ---------------- MD4（NTLM 用） ----------------
def _lrot(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def md4(msg: bytes) -> bytes:
    ml = len(msg) * 8
    msg += b"\x80"
    while len(msg) % 64 != 56:
        msg += b"\x00"
    msg += struct.pack("<Q", ml)
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for i in range(0, len(msg), 64):
        X = list(struct.unpack("<16I", msg[i:i + 64]))
        A, B, C, D = a, b, c, d
        for j in range(16):
            k, s = j, (3, 7, 11, 19)[j % 4]
            f = (B & C) | (~B & D)
            A = _lrot((A + f + X[k]) & 0xFFFFFFFF, s)
            A, B, C, D = D, A, B, C
        for j in range(16):
            k = (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)[j]
            s = (3, 5, 9, 13)[j % 4]
            f = (B & C) | (B & D) | (C & D)
            A = _lrot((A + f + X[k] + 0x5A827999) & 0xFFFFFFFF, s)
            A, B, C, D = D, A, B, C
        for j in range(16):
            k = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)[j]
            s = (3, 9, 11, 15)[j % 4]
            f = B ^ C ^ D
            A = _lrot((A + f + X[k] + 0x6ED9EBA1) & 0xFFFFFFFF, s)
            A, B, C, D = D, A, B, C
        a = (a + A) & 0xFFFFFFFF
        b = (b + B) & 0xFFFFFFFF
        c = (c + C) & 0xFFFFFFFF
        d = (d + D) & 0xFFFFFFFF
    return struct.pack("<4I", a, b, c, d)


def ntlm(pwd: str) -> str:
    return md4(pwd.encode("utf-16-le")).hex()


# ---------------- 内置字典 ----------------
BUILTIN = [
    "", "password", "Password", "Password1", "Password123", "passw0rd", "P@ssw0rd", "P@ssword",
    "p@ssw0rd", "p@ssw0rd123", "123456", "12345678", "123456789", "1234567890", "1234567",
    "qwerty", "qwerty123", "abc123", "111111", "000000", "666666", "888888", "123123",
    "admin", "administrator", "Admin", "Admin123", "admin123", "administrator123", "root",
    "toor", "test", "test123", "guest", "guest123", "user", "user123", "default", "changeme",
    "letmein", "welcome", "welcome1", "welcome123", "iloveyou", "monkey", "dragon", "master",
    "shadow", "sunshine", "princess", "football", "baseball", "superman", "batman", "trustno1",
    "flag", "flag123", "FLAG", "ctf", "ctf123", "CTF", "CTF123", "ctf2024", "ctf2019",
    "hack", "hacker", "hacker123", "pwn", "pwned", "sec", "security", "secret", "secret123",
    "win2003", "Win2003", "windows", "windows123", "microsoft", "vmware", "VMware",
    "1qaz2wsx", "1q2w3e4r", "qazwsx", "zaq12wsx", "!qaz2wsx", "asdfgh", "zxcvbn",
    "aa123456", "a123456", "abcd1234", "abc123456", "1qaz@WSX", "Qwer1234", "qwer1234",
    "Passw0rd!", "Password!", "Admin@123", "admin@123", "P@ssw0rd!", "123qwe", "1234qwer",
    "iloveyou1", "lovely", "love", "loveme", "whatever", "nothing", "unknown", "temp",
    "temp123", "temporary", "system", "System", "local", "LocalService", "NetworkService",
    "sam", "sam123", "lsass", "lsass123", "dump", "dump123", "DumpIt", "volatility",
    "mimikatz", "Mimikatz", "sekurlsa", "hash", "hash123", "crack", "crackme",
]

COMMON_SUFFIX = ["", "1", "12", "123", "1234", "12345", "123456", "!",
                 "@123", "2020", "2021", "2022", "2023", "2024", "2019"]


def _read_wordlist(path: str, limit: int = 6_000_000) -> tuple[list[str], str]:
    """读字典文件，自动按 UTF-8 / GBK 回退。"""
    for enc in ("utf-8", "gbk", "latin-1"):
        try:
            with open(path, "r", encoding=enc, errors="strict") as fh:
                words = []
                for line in fh:
                    w = line.rstrip("\r\n")
                    if w:
                        words.append(w)
                    if len(words) >= limit:
                        break
            return words, enc
        except UnicodeDecodeError:
            continue
        except OSError as exc:
            return [], str(exc)
    return [], "decode failed"


def build_words(mode: str, text: str = "", path: str = "",
                target_names: list[str] | None = None) -> tuple[list[str], str]:
    """组装候选密码表。返回 (words, 说明)。"""
    words: list[str] = []
    note = []
    if mode in ("builtin", "auto", "all"):
        words.extend(BUILTIN)
        note.append("内置 %d 条" % len(BUILTIN))
    if text:
        extra = [w.strip() for w in text.replace("\r", "\n").replace(",", "\n").split("\n")]
        extra = [w for w in extra if w]
        words.extend(extra)
        note.append("自定义 %d 条" % len(extra))
    if path and os.path.isfile(path):
        got, enc = _read_wordlist(path)
        words.extend(got)
        note.append("字典文件 %d 条（%s）" % (len(got), enc))
    elif path:
        note.append("字典文件不存在：%s" % path)
    # 用户名变体（CTF 里常见 admin/admin123/Admin2024 这类）
    if mode in ("variants", "auto", "all") and target_names:
        base = []
        for n in target_names:
            n = (n or "").strip()
            if not n:
                continue
            base.append(n)
            base.append(n.lower())
            base.append(n.capitalize())
            base.append(n.upper())
        seen = set()
        for b in base:
            if b in seen:
                continue
            seen.add(b)
            for suf in COMMON_SUFFIX:
                words.append(b + suf)
        note.append("用户名变体 %d 条" % len(words))
    # 去重保序
    out, seen2 = [], set()
    for w in words:
        if w in seen2:
            continue
        seen2.add(w)
        out.append(w)
    return out, "；".join(note)


def crack_ntlm(targets: list[dict], words: list[str], progress=None) -> dict:
    """targets: [{user, hash}]；words: 候选密码。返回命中与统计。"""
    want: dict[str, list[str]] = {}
    skipped = []
    for t in targets:
        h = (t.get("hash") or "").strip().lower()
        if not h or h == EMPTY_LM:
            continue
        if len(h) != 32:
            skipped.append({"user": t.get("user"), "hash": h, "why": "不是 32 位十六进制 MD4"})
            continue
        want.setdefault(h, []).append(t.get("user") or "")
    found: dict[str, str] = {}
    t0 = time.time()
    tried = 0
    total = len(words)
    for i, w in enumerate(words):
        tried += 1
        h = ntlm(w)
        if h in want:
            for user in want[h]:
                found[user or h] = w
            want.pop(h, None)
            if not want:
                break
        if progress and i % 2000 == 0:
            progress(i, total)
    elapsed = time.time() - t0
    results = []
    for t in targets:
        h = (t.get("hash") or "").strip().lower()
        user = t.get("user") or ""
        results.append({
            "user": user,
            "hash": h,
            "password": found.get(user or h),
            "cracked": (user or h) in found,
        })
    return {
        "ok": True,
        "results": results,
        "skipped": skipped,
        "tried": tried,
        "dict_size": total,
        "elapsed": round(elapsed, 2),
        "speed": round(tried / elapsed) if elapsed > 0 else 0,
        "cracked": sum(1 for r in results if r["cracked"]),
    }


# ---------------- hashcat 后端 + 内置 rockyou ----------------

ROCKYOU_GZ = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          "data", "rockyou.txt.gz")


def find_hashcat() -> str | None:
    """找 hashcat.exe。按环境变量 → 常见安装位置 → PATH 顺序。"""
    cands = [os.environ.get("MEMFORGE_HASHCAT") or ""]
    cands += [
        r"D:\tools\hashcat-7.0.0\hashcat.exe",
        r"D:\tools\hashcat\hashcat.exe",
        r"C:\Tools\hashcat\hashcat.exe",
    ]
    for d in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
        root = os.environ.get(d)
        if root:
            cands.append(os.path.join(root, "hashcat", "hashcat.exe"))
    try:
        w = shutil.which("hashcat")
        if w:
            cands.append(w)
    except Exception:  # noqa: BLE001
        pass
    for p in cands:
        if p and os.path.isfile(p):
            return os.path.abspath(p)
    return None


def ensure_rockyou(cache_dir: str) -> tuple[str | None, str]:
    """把内置的 rockyou.txt.gz 解成明文并缓存。返回 (路径, 说明)。

    首次约 0.5 秒 / 133 MB；之后直接复用缓存。
    hashcat 不吃 .gz，纯 Python 后端虽然能流式读 gz 但慢一倍，所以统一解压。
    """
    if not os.path.isfile(ROCKYOU_GZ):
        return None, "内置 rockyou 不存在（data/rockyou.txt.gz 没打包进来）"
    out = os.path.join(cache_dir, "rockyou.txt")
    try:
        if os.path.isfile(out):
            sz = os.path.getsize(out)
            if sz > 100 * 1024 * 1024:      # 133 MB 左右算完整
                return out, "rockyou 缓存命中（%.0f MB）" % (sz / 1048576)
        os.makedirs(cache_dir, exist_ok=True)
        tmp = out + ".tmp"
        with gzip.open(ROCKYOU_GZ, "rb") as src, open(tmp, "wb") as dst:
            shutil.copyfileobj(src, dst, 4 * 1024 * 1024)
        os.replace(tmp, out)
        return out, "rockyou 已解压（%.0f MB）" % (os.path.getsize(out) / 1048576)
    except (OSError, EOFError) as exc:
        return None, "rockyou 解压失败：%s" % exc


def crack_ntlm_hashcat(targets: list[dict], wordlist: str, hashcat: str | None = None,
                       progress=None) -> dict:
    """用 hashcat 跑 NTLM（模式 1000）。返回结构与 crack_ntlm 一致。

    实测 RTX 5070 + OpenCL：NTLM 约 69.8 GH/s；rockyou 1434 万条全跑完约 10 秒
    （绝大部分耗时是加载字典和启动，不是算力）。纯 Python 单线程同样字典要 330 秒。
    """
    hc = hashcat or find_hashcat()
    if not hc:
        return {"ok": False, "error": "没找到 hashcat.exe（可设环境变量 MEMFORGE_HASHCAT）",
                "results": [], "tried": 0, "elapsed": 0, "engine": "hashcat"}
    if not wordlist or not os.path.isfile(wordlist):
        return {"ok": False, "error": "字典文件不存在：%s" % wordlist,
                "results": [], "tried": 0, "elapsed": 0, "engine": "hashcat"}

    want: dict[str, list[str]] = {}
    skipped = []
    for t in targets:
        h = (t.get("hash") or "").strip().lower()
        if not h or h == EMPTY_LM:
            continue
        if len(h) != 32:
            skipped.append({"user": t.get("user"), "hash": h, "why": "不是 32 位十六进制 MD4"})
            continue
        want.setdefault(h, []).append(t.get("user") or "")
    if not want:
        return {"ok": True, "results": [], "tried": 0, "elapsed": 0,
                "engine": "hashcat", "skipped": skipped, "note": "没有可爆破的哈希"}

    tmpdir = tempfile.mkdtemp(prefix="mfhc-")
    hfile = os.path.join(tmpdir, "hash.txt")
    ofile = os.path.join(tmpdir, "out.txt")
    try:
        with open(hfile, "w", encoding="utf-8", newline="\n") as fh:
            for h in want:
                fh.write(h + "\n")
        # hashcat 有单实例锁：残留进程会让新实例直接报
        # "Already an instance ... running on pid N" 并秒退。
        # 每次用独立 --session（独立 .restore 文件）就能绕开。
        sess = "mf" + uuid.uuid4().hex[:12]
        cmd = [hc, "-m", "1000", "-a", "0", hfile, wordlist,
               "--potfile-disable", "--quiet", "-o", ofile, "--force",
               "--session", sess, "--restore-disable",
               "-w", "3", "--status", "--status-timer", "2"]
        logfile = os.path.join(tmpdir, "hashcat.log")
        t0 = time.time()
        # 注意：这里不能用 capture_output=True —— PyInstaller 出来的 exe 里
        # 给子进程开管道偶尔会失败（拿不到退出码或直接 -1）。改成重定向到文件最稳。
        try:
            with open(logfile, "wb") as lf:
                proc = subprocess.run(cmd, cwd=os.path.dirname(hc), stdout=lf,
                                      stderr=subprocess.STDOUT, timeout=1800,
                                      creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except OSError as exc:
            return {"ok": False, "error": "启动 hashcat 失败：%s（路径 %s）" % (exc, hc),
                    "results": [], "tried": 0, "elapsed": 0, "engine": "hashcat"}
        elapsed = time.time() - t0
        found: dict[str, str] = {}
        if os.path.isfile(ofile):
            with open(ofile, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.rstrip("\r\n")
                    if ":" in line:
                        h, pw = line.rsplit(":", 1)
                        found[h.strip().lower()] = pw

        results = []
        for t in targets:
            h = (t.get("hash") or "").strip().lower()
            user = t.get("user") or ""
            pw = found.get(h)
            results.append({
                "user": user,
                "hash": h,
                "password": pw,
                "cracked": pw is not None,
                "tried": len(want),
                "source": "rockyou" if wordlist.endswith("rockyou.txt") else os.path.basename(wordlist),
            })
        tail = ""
        try:
            with open(logfile, "rb") as lf:
                tail = lf.read()[-600:].decode("utf-8", "replace")
        except OSError:
            pass
        # hashcat 退出码 0=全部破解 1=有未破解 2=错误
        if proc.returncode not in (0, 1):
            return {"ok": False, "error": "hashcat 退出码 %d：%s" % (proc.returncode, tail.strip()[:400]),
                    "results": results, "tried": len(want), "elapsed": elapsed, "engine": "hashcat"}
        hits = sum(1 for r in results if r["password"] is not None)
        return {"ok": True, "results": results, "tried": len(want), "elapsed": round(elapsed, 1),
                "speed": 0, "cracked": hits, "hits": hits,
                "engine": "hashcat", "skipped": skipped,
                "note": "hashcat %s" % ("全部破解" if proc.returncode == 0 else "部分破解")}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "hashcat 超时（30 分钟）", "results": [],
                "tried": 0, "elapsed": 1800, "engine": "hashcat"}
    finally:
        try:
            shutil.rmtree(tmpdir, ignore_errors=True)
        except Exception:  # noqa: BLE001
            pass


def check_one(password: str, hashes: list[str]) -> dict:
    """单密码校验：算它的 NTLM 再去比对（CTF 猜密码时最快）。"""
    h = ntlm(password)
    hits = [x for x in hashes if (x or "").strip().lower() == h]
    return {"password": password, "ntlm": h, "match": bool(hits), "matched": hits}


# ---------------- LSA 机密解码 ----------------
def _looks_like_text(s: str) -> bool:
    """判断解出来的串像不像真文本。

    关键：不能用 str.isprintable()——它对中文乱码也返回 True，
    于是「貏ᓆ巬」这种 UTF-16LE 误解码会被当成成功。这里改成：
    ASCII 可打印 + CJK 占比够高，且不含 Unicode 私用区（乱码的典型标志）。
    """
    if not s:
        return False
    n = len(s)
    priv = sum(1 for ch in s if 0xE000 <= ord(ch) <= 0xF8FF)
    if priv:
        return False
    ascii_ok = sum(1 for ch in s if 0x20 <= ord(ch) <= 0x7E or ch in "\r\n\t")
    cjk = sum(1 for ch in s if 0x4E00 <= ord(ch) <= 0x9FFF)
    return (ascii_ok + cjk) / n >= 0.85


def decode_lsa_secret(hexstr: str) -> dict:
    """Vol3 lsadump 的 Hex 字段解码。

    结构（Win7+）：
        DWORD declared   明文长度（字节）
        12 字节          未知/时间戳
        data[declared]   明文，多数是 UTF-16LE
    剩下的字节是加密/二进制部分，不是明文 —— 必须按 declared 截断，
    否则会把加密尾巴当文本一起解，出来就是乱码。
    """
    clean = (hexstr or "").replace(" ", "").replace("\n", "").strip()
    if not clean:
        return {"ok": False, "error": "空数据"}
    try:
        raw = bytes.fromhex(clean)
    except ValueError as exc:
        return {"ok": False, "error": "不是合法十六进制：%s" % exc}

    declared = struct.unpack("<I", raw[:4])[0] if len(raw) >= 4 else 0
    out = {"ok": True, "length": len(raw), "declared": declared,
           "text": "", "encoding": "", "hex": clean}

    # 按 declared 截断；declared 明显不合理时退回「跳过 16 字节头」
    if 0 < declared <= len(raw) - 16:
        body = raw[16:16 + declared]
        out["body_bytes"] = len(body)
    elif declared == 0:
        body = raw[16:] if len(raw) > 16 else raw
        out["body_bytes"] = len(body)
        out["note"] = "长度字段为 0：这条机密没有明文载荷"
    else:
        body = raw[16:] if len(raw) > 16 else raw
        out["body_bytes"] = len(body)
        out["note"] = "长度字段 %d 超出数据范围，按剩余字节处理" % declared

    out["body_hex"] = body.hex()

    for enc in ("utf-16-le", "utf-8", "gbk"):
        try:
            txt = body.decode(enc, errors="strict").replace("\x00", "").strip()
        except UnicodeDecodeError:
            continue
        if _looks_like_text(txt):
            clean_txt = "".join(ch if (ch in "\t\n" or 0x20 <= ord(ch)) else " " for ch in txt).strip()
            out["text"] = clean_txt
            out["encoding"] = enc
            return out
    if declared == 0:
        out["encoding"] = "empty"
        out["text"] = ""
        return out
    out["encoding"] = "binary"
    return out
