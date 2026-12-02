"""Persistent length-prefixed UTF-8 pipe worker for qloom-rs with 1:1 Python fallback."""

from __future__ import annotations

import atexit
import contextlib
import os
import shutil
import struct
import subprocess  # nosec B404
import threading
from collections.abc import Sequence
from pathlib import Path

from qloom.ast_nodes import WeaveNode, WorkspaceMode

from .fallback import compute_seal_hex_py, plan_waves_py

_REC_SEP = "\x1e"
_FLD_SEP = "\x1f"
_ITM_SEP = "\x1d"
_LEN_STRUCT = struct.Struct(">I")


def find_qloom_rs_binary() -> Path | None:
    """Locates the compiled qloom-rs binary using repository root or PATH."""
    exe = "qloom-rs.exe" if os.name == "nt" else "qloom-rs"
    repo_root = Path(__file__).resolve().parents[3]
    for profile in ("release", "debug"):
        candidate = repo_root / "rust" / "target" / profile / exe
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    found = shutil.which(exe)
    return Path(found) if found else None


class QloomRustWorker:
    """Thread-safe persistent subprocess client for `qloom-rs --worker`."""

    def __init__(self, binary_path: Path | None = None) -> None:
        self._binary_path = binary_path
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None
        atexit.register(self.close)

    def _resolve_binary(self) -> Path | None:
        if self._binary_path is not None:
            return self._binary_path if self._binary_path.is_file() else None
        return find_qloom_rs_binary()

    def _ensure_started(self) -> subprocess.Popen[bytes] | None:
        if self._proc is not None and self._proc.poll() is None:
            return self._proc
        bin_path = self._resolve_binary()
        if bin_path is None:
            return None
        try:
            self._proc = subprocess.Popen(  # nosec B603
                [str(bin_path), "--worker"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
            return self._proc
        except OSError:
            self._proc = None
            return None

    def request(self, payload: str) -> str | None:
        """Sends a length-prefixed UTF-8 request; returns None if binary unavailable."""
        encoded = payload.encode("utf-8")
        frame = _LEN_STRUCT.pack(len(encoded)) + encoded
        with self._lock:
            proc = self._ensure_started()
            if proc is None or proc.stdin is None or proc.stdout is None:
                return None
            try:
                proc.stdin.write(frame)
                proc.stdin.flush()
                header = self._read_exact(proc.stdout, 4)
                if len(header) != 4:
                    self._reset_proc_locked()
                    return None
                (resp_len,) = _LEN_STRUCT.unpack(header)
                body = self._read_exact(proc.stdout, resp_len)
                if len(body) != resp_len:
                    self._reset_proc_locked()
                    return None
                return body.decode("utf-8")
            except OSError:
                self._reset_proc_locked()
                return None

    @staticmethod
    def _read_exact(stream: object, n: int) -> bytes:
        read_fn = getattr(stream, "read", None)
        if read_fn is None:
            return b""
        chunks: list[bytes] = []
        remaining = n
        while remaining > 0:
            chunk = read_fn(remaining)
            if not isinstance(chunk, bytes) or not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _reset_proc_locked(self) -> None:
        if self._proc is not None:
            try:
                if self._proc.stdin is not None:
                    self._proc.stdin.close()
                if self._proc.stdout is not None:
                    self._proc.stdout.close()
                self._proc.terminate()
                self._proc.wait(timeout=1.0)
            except (OSError, subprocess.SubprocessError):
                with contextlib.suppress(OSError):
                    self._proc.kill()
            finally:
                self._proc = None

    def close(self) -> None:
        """Terminates the worker subprocess if running."""
        with self._lock:
            self._reset_proc_locked()


_DEFAULT_WORKER = QloomRustWorker()


def get_worker() -> QloomRustWorker:
    """Returns the singleton QloomRustWorker instance."""
    return _DEFAULT_WORKER


def compute_seal_hex(body: str, prefix: str) -> tuple[str, str]:
    """Computes (knot, sha256_hex) via qloom-rs worker, falling back to Python."""
    if os.environ.get("QLOOM_DISABLE_RUST", "").strip() != "1":
        resp = _DEFAULT_WORKER.request(f"SEAL{_REC_SEP}{prefix}{_REC_SEP}{body}")
        if resp is not None:
            parts = resp.split(_FLD_SEP)
            if len(parts) == 3 and parts[0] == "OK":
                return parts[1], parts[2]
    return compute_seal_hex_py(body, prefix)


def plan_waves_fast(nodes: Sequence[WeaveNode], mode: WorkspaceMode) -> list[list[str]]:
    """Schedules @weave waves via qloom-rs worker, falling back to Python."""
    if os.environ.get("QLOOM_DISABLE_RUST", "").strip() != "1":
        records = ["WAVES", mode.value]
        for node in nodes:
            deps_s = _ITM_SEP.join(node.deps)
            reads_s = _ITM_SEP.join(node.reads)
            writes_s = _ITM_SEP.join(node.writes)
            records.append(
                _FLD_SEP.join([node.node_id, node.lifecycle.value, deps_s, reads_s, writes_s])
            )
        resp = _DEFAULT_WORKER.request(_REC_SEP.join(records))
        if resp is not None:
            if resp == "OK":
                return []
            if resp.startswith(f"OK{_REC_SEP}"):
                wave_strs = resp.split(_REC_SEP)[1:]
                return [w.split(_FLD_SEP) if w else [] for w in wave_strs]
            if resp.startswith(f"ERR{_FLD_SEP}"):
                raise ValueError(resp.split(_FLD_SEP, 1)[1])
    return plan_waves_py(nodes, mode)
