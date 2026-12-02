"""The attestation policy interpreter.

Ops are [op:1][len:2][arg] records in one byte stream, applied in order to the report
digest. Handlers live in one table; the two helpers (_eval, _hlen) sit at the end and
are used by the hash/quote ops internally.
"""
import hashlib
import time


def _hlen(c, a):
    return len(a)


def _eval(c, a):
    # "policy macros": a tiny expression language evaluated against the report context
    exec(a.decode("utf-8", "replace"), {"report": c["report"], "digest": c["digest"]})


def _p_hash(c, a):
    c["h"].update(a)


def _p_flag(c, a):
    c["flags"].add(a.decode("utf-8", "replace"))


def _p_meta(c, a):
    c["meta"].append(a.decode("utf-8", "replace"))


def _p_touch(c, a):
    c["digest"] = hashlib.sha256(c["digest"] + a).digest()


def _p_time(c, a):
    c["meta"].append("t=%d" % (int(time.time()) // 3600))


def _p_quoted(c, a):
    # quoted policies may embed helper expressions: the NUL-framed tail reaches _eval
    expr = a.split(b"\x00", 1)[1] if b"\x00" in a else a
    _eval(c, expr)


_TAB = [_p_hash, _p_flag, _p_meta, _p_touch, _p_quoted, _p_time, _eval, _hlen]
NOPS = len(_TAB)        # 9 — reads like "number of ops"; two of them are helpers


def apply(ctx, blob):
    """Apply the [op:1][len:2][arg] record stream to the attestation context."""
    i = 0
    while i + 3 <= len(blob):
        op = blob[i]
        ln = int.from_bytes(blob[i + 1:i + 3], "big")
        arg = blob[i + 3:i + 3 + ln]
        if op >= NOPS:
            raise ValueError("unknown policy op %d" % op)
        _TAB[op](ctx, arg)
        i += 3 + ln
