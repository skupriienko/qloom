"""Rust acceleration bridge with deterministic pure-Python fallback."""

from __future__ import annotations

from .fallback import compute_seal_hex_py, plan_waves_py
from .worker import (
    QloomRustWorker,
    compute_seal_hex,
    find_qloom_rs_binary,
    get_worker,
    plan_waves_fast,
)

__all__ = [
    "QloomRustWorker",
    "compute_seal_hex",
    "compute_seal_hex_py",
    "find_qloom_rs_binary",
    "get_worker",
    "plan_waves_fast",
    "plan_waves_py",
]
