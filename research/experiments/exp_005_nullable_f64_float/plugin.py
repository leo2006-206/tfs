"""Python ctypes adapter wrapping native Rust `libexp005.so` for `harness/runner.py`."""

from __future__ import annotations

import ctypes
import os
from pathlib import Path

EXP_DIR = Path(__file__).resolve().parent
LIB_PATH = EXP_DIR / "target" / "release" / "libexp005.so"


class BufOut(ctypes.Structure):
    _fields_ = [
        ("ptr", ctypes.c_void_p),
        ("len", ctypes.c_size_t),
        ("cap", ctypes.c_size_t),
        ("ok", ctypes.c_int),
    ]


_lib = ctypes.CDLL(str(LIB_PATH))
_lib.exp005_encode.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint32]
_lib.exp005_encode.restype = BufOut
_lib.exp005_decode.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
_lib.exp005_decode.restype = BufOut
_lib.exp005_free.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_size_t]
_lib.exp005_free.restype = None

MODE_MAP = {
    "base": 0,
    "f64_raw_le": 1,
    "f64_shuffle": 2,
    "f64_bytedelta": 3,
    "f64_xor": 4,
    "f64_ulp": 5,
    "f64_ulp_f32": 6,
    "f64_corra": 7,
    "f64_adaptive": 8,
    "f64_adaptive_ungated": 9,
}


def encode_mode(data: bytes, mode_name: str) -> bytes:
    if mode_name not in MODE_MAP:
        raise ValueError(f"Unknown mode {mode_name!r}; choose from {sorted(MODE_MAP)}")
    res = _lib.exp005_encode(data, len(data), MODE_MAP[mode_name])
    if not res.ok:
        raise RuntimeError(f"exp005_encode failed for mode={mode_name}")
    try:
        return ctypes.string_at(res.ptr, res.len) if res.len else b""
    finally:
        _lib.exp005_free(res.ptr, res.len, res.cap)


def encode(data: bytes) -> bytes:
    mode_name = os.environ.get("EXP005_MODE", "f64_adaptive")
    return encode_mode(data, mode_name)


def decode(data: bytes) -> bytes:
    res = _lib.exp005_decode(data, len(data))
    if not res.ok:
        raise RuntimeError("exp005_decode failed")
    try:
        return ctypes.string_at(res.ptr, res.len) if res.len else b""
    finally:
        _lib.exp005_free(res.ptr, res.len, res.cap)
