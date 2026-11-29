"""深挖：直接在原始镜像里按字节搜关键字（ASCII + UTF-16LE），命中带偏移与上下文。"""
from __future__ import annotations

import os
import threading
import time

CHUNK = 64 * 1024 * 1024
OVERLAP = 512  # 足够覆盖常见关键字跨块


def _printable(b: bytes) -> str:
    out = []
    for ch in b:
        if 32 <= ch < 127:
            out.append(chr(ch))
        elif ch in (9, 10, 13):
            out.append(" ")
        else:
            out.append(".")
    return "".join(out)


def scan(image: str, needle: str, on_progress=None, cancel: threading.Event | None = None,
         max_hits: int = 2000, context: int = 96) -> list[dict]:
    """返回 [{offset, hex, mode, context}]，最多 max_hits 条。"""
    if not needle:
        return []
    size = os.path.getsize(image)
    patterns = [(needle.encode("utf-8", "ignore"), "ascii")]
    try:
        patterns.append((needle.encode("utf-16-le", "ignore"), "utf16"))
    except UnicodeEncodeError:
        pass
    patterns = [(p, m) for p, m in patterns if p]
    hits: list[dict] = []
    done = 0
    t0 = time.time()
    with open(image, "rb") as f:
        carry = b""
        carry_off = 0
        while True:
            if cancel is not None and cancel.is_set():
                break
            chunk = f.read(CHUNK)
            if not chunk:
                break
            buf = carry + chunk
            base_off = carry_off
            for pat, mode in patterns:
                start = 0
                while True:
                    idx = buf.find(pat, start)
                    if idx < 0:
                        break
                    abs_off = base_off + idx
                    lo = max(0, idx - context)
                    hi = min(len(buf), idx + len(pat) + context)
                    hits.append({
                        "Offset": hex(abs_off),
                        "Mode": mode,
                        "Keyword": needle,
                        "Context": _printable(buf[lo:hi]),
                    })
                    start = idx + 1
                    if len(hits) >= max_hits:
                        break
                if len(hits) >= max_hits:
                    break
            done += len(chunk)
            carry = buf[-OVERLAP:]
            carry_off = base_off + len(buf) - len(carry)
            if on_progress:
                on_progress(min(99.0, done * 100.0 / max(size, 1)))
            if len(hits) >= max_hits:
                break
    if on_progress:
        on_progress(100.0)
    for h in hits:
        h["ScanSeconds"] = round(time.time() - t0, 1)
    return hits
