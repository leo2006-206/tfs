"""Python ctypes adapter wrapping compiled native Rust `libexp002.so` for `harness/runner.py`."""

from __future__ import annotations

import ctypes
import os
from pathlib import Path

LIB_PATH = Path(__file__).resolve().parent / "libexp002.so"


class BufOut(ctypes.Structure):
    _fields_ = [
        ("ptr", ctypes.c_void_p),
        ("len", ctypes.c_size_t),
        ("cap", ctypes.c_size_t),
        ("ok", ctypes.c_int),
    ]


_lib = ctypes.CDLL(str(LIB_PATH))
_lib.exp002_encode.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint32]
_lib.exp002_encode.restype = BufOut
_lib.exp002_decode.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
_lib.exp002_decode.restype = BufOut
_lib.exp002_free.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_size_t]
_lib.exp002_free.restype = None

FEATURE_MAP = {
    "base": 0,
    "base+corra": 1,
    "base+hex": 2,
    "base+rawdelim": 4,
    "base+corra+hex": 3,
    "base+hex+rawdelim": 6,
    "base+all": 7,
}

_MODE = os.environ.get("EXP002_FEATURES", "base+all")
if _MODE not in FEATURE_MAP:
    raise ValueError(f"Unknown EXP002_FEATURES={_MODE!r}; choose from {sorted(FEATURE_MAP)}")
_FEATURES = FEATURE_MAP[_MODE]


def encode(data: bytes) -> bytes:
    res = _lib.exp002_encode(data, len(data), _FEATURES)
    if not res.ok:
        raise RuntimeError("exp002_encode failed")
    try:
        return ctypes.string_at(res.ptr, res.len) if res.len else b""
    finally:
        _lib.exp002_free(res.ptr, res.len, res.cap)


def decode(data: bytes) -> bytes:
    res = _lib.exp002_decode(data, len(data))
    if not res.ok:
        raise RuntimeError("exp002_decode failed")
    try:
        return ctypes.string_at(res.ptr, res.len) if res.len else b""
    finally:
        _lib.exp002_free(res.ptr, res.len, res.cap)
