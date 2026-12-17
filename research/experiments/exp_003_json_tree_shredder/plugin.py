"""Python ctypes adapter wrapping compiled native Rust `libexp003.so` for `harness/runner.py`."""

from __future__ import annotations

import ctypes
import os
from pathlib import Path

LIB_PATH = Path(__file__).resolve().parent / "libexp003.so"


class BufOut(ctypes.Structure):
    _fields_ = [
        ("ptr", ctypes.c_void_p),
        ("len", ctypes.c_size_t),
        ("cap", ctypes.c_size_t),
        ("ok", ctypes.c_int),
    ]


_lib = ctypes.CDLL(str(LIB_PATH))
_lib.exp003_encode.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint32]
_lib.exp003_encode.restype = BufOut
_lib.exp003_decode.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
_lib.exp003_decode.restype = BufOut
_lib.exp003_free.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_size_t]
_lib.exp003_free.restype = None

MODE_MAP = {
    "v0_fmt_only": 0,
    "v1_shape_col": 1,
    "v2_shape_dict": 2,
    "v3_full": 3,
}

_MODE_NAME = os.environ.get("EXP003_MODE", "v3_full")
if _MODE_NAME not in MODE_MAP:
    raise ValueError(f"Unknown EXP003_MODE={_MODE_NAME!r}; choose from {sorted(MODE_MAP)}")
_MODE = MODE_MAP[_MODE_NAME]


def encode(data: bytes) -> bytes:
    res = _lib.exp003_encode(data, len(data), _MODE)
    if not res.ok:
        raise RuntimeError("exp003_encode failed")
    try:
        return ctypes.string_at(res.ptr, res.len) if res.len else b""
    finally:
        _lib.exp003_free(res.ptr, res.len, res.cap)


def decode(data: bytes) -> bytes:
    res = _lib.exp003_decode(data, len(data))
    if not res.ok:
        raise RuntimeError("exp003_decode failed")
    try:
        return ctypes.string_at(res.ptr, res.len) if res.len else b""
    finally:
        _lib.exp003_free(res.ptr, res.len, res.cap)
