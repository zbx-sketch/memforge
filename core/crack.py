"""哈希爆破 / LSA 机密解码。

不依赖 hashcat：内置一份精简字典 + 纯 Python MD4（实测 43k hash/s 单线程）。
算力有限，字典超过百万级建议改用 hashcat（NTLM = -m 1000）。
"""
from __future__ import annotations

import os
import struct
import time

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
