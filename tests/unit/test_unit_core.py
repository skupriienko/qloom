"""Unit tests for qloom.rust_core, SHA-256 sealing, and Bernstein wave planning."""

from __future__ import annotations

import gc
import os
import subprocess
import weakref
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import qloom
from qloom.ast_nodes import AgentState, NodeLifecycle, Spin, WeaveNode, WorkspaceMode
from qloom.rust_core import (
    QloomRustWorker,
    compute_seal_hex,
    compute_seal_hex_py,
    find_qloom_rs_binary,
    plan_waves_fast,
    plan_waves_py,
)


def test_rust_binary_discovered_and_matches_python_seal() -> None:
    bin_path = find_qloom_rs_binary()
    assert bin_path is not None and bin_path.is_file()

    for body in ("", "abc", "hello\nworld\n", "unicode-тест-🔐"):
        for prefix in ("qloom", "quipu"):
            rust_seal = compute_seal_hex(body, prefix)
            py_seal = compute_seal_hex_py(body, prefix)
            assert rust_seal == py_seal
            assert rust_seal[0].startswith(f"{prefix}-")
            assert len(rust_seal[1]) == 64


def test_rust_worker_ping_and_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    worker = QloomRustWorker()
    try:
        resp = worker.request("PING")
        assert resp is not None and resp.startswith("OK\x1f")
    finally:
        worker.close()

    monkeypatch.setenv("QLOOM_DISABLE_RUST", "1")
    assert compute_seal_hex("abc", "qloom") == compute_seal_hex_py("abc", "qloom")

    missing_worker = QloomRustWorker(binary_path=Path("/nonexistent/qloom-rs"))
    assert missing_worker.request("PING") is None


def test_wave_planner_rust_matches_python_and_rejects_cycles() -> None:
    nodes = [
        WeaveNode(
            node_id="n_plan",
            spin=Spin.Z,
            state=AgentState.PLANNING.value,
            lifecycle=NodeLifecycle.DONE,
            reads=["spec.md"],
        ),
        WeaveNode(
            node_id="n_a",
            spin=Spin.S,
            state=AgentState.EXECUTING.value,
            lifecycle=NodeLifecycle.PENDING,
            deps=["n_plan"],
            writes=["shared.py"],
        ),
        WeaveNode(
            node_id="n_b",
            spin=Spin.Z,
            state=AgentState.VERIFYING.value,
            lifecycle=NodeLifecycle.ACTIVE,
            deps=["n_plan"],
            reads=["shared.py"],
        ),
        WeaveNode(
            node_id="n_c",
            spin=Spin.S,
            state=AgentState.EXECUTING.value,
            lifecycle=NodeLifecycle.PENDING,
            deps=["n_plan"],
            writes=["other.py"],
        ),
    ]
    assert plan_waves_fast(nodes, WorkspaceMode.SHARE) == [["n_plan"], ["n_a", "n_c"], ["n_b"]]
    assert plan_waves_fast(nodes, WorkspaceMode.SHARE) == plan_waves_py(nodes, WorkspaceMode.SHARE)
    assert plan_waves_fast(nodes, WorkspaceMode.BRANCH) == [["n_plan"], ["n_a", "n_b", "n_c"]]

    cyclic = [
        WeaveNode(node_id="a", spin=Spin.Z, state=AgentState.PLANNING.value, deps=["b"]),
        WeaveNode(node_id="b", spin=Spin.Z, state=AgentState.PLANNING.value, deps=["a"]),
    ]
    with pytest.raises(ValueError, match="Cycle or missing dependency"):
        plan_waves_fast(cyclic, WorkspaceMode.SHARE)
    with pytest.raises(ValueError, match="Cycle or missing dependency"):
        plan_waves_py(cyclic, WorkspaceMode.SHARE)


def test_compute_seal_disabled_rust_env_parity(monkeypatch: pytest.MonkeyPatch) -> None:
    doc = qloom.sample_qloom(version="QLOOM/2.0")
    seal_rust = qloom.compute_seal(doc)
    monkeypatch.setenv("QLOOM_DISABLE_RUST", "1")
    seal_py = qloom.compute_seal(doc)
    assert os.environ.get("QLOOM_DISABLE_RUST") == "1"
    assert seal_rust == seal_py


def _make_mock_proc(poll_result: int | None = None) -> MagicMock:
    proc = MagicMock(spec=subprocess.Popen)
    proc.poll.return_value = poll_result
    proc.stdin = MagicMock()
    proc.stdout = MagicMock()
    proc.stderr = MagicMock()
    return proc


def test_worker_weakref_finalize_no_atexit_pinning() -> None:
    worker = QloomRustWorker(binary_path=Path("/nonexistent/qloom-rs"))
    proc = _make_mock_proc(poll_result=None)
    worker._proc = proc
    wref = weakref.ref(worker)

    del worker
    gc.collect()

    assert wref() is None
    proc.stdin.close.assert_called_once()
    proc.stdout.close.assert_called_once()
    proc.stderr.close.assert_called_once()
    proc.terminate.assert_called_once()
    proc.wait.assert_called_once_with(timeout=1.0)


def test_worker_replaces_dead_proc_closes_pipes_and_waits() -> None:
    worker = QloomRustWorker(binary_path=Path("/nonexistent/qloom-rs"))
    dead_proc = _make_mock_proc(poll_result=1)
    worker._proc = dead_proc

    assert worker._ensure_started() is None
    assert worker._proc is None
    dead_proc.stdin.close.assert_called_once()
    dead_proc.stdout.close.assert_called_once()
    dead_proc.stderr.close.assert_called_once()
    dead_proc.wait.assert_called_once_with()


def test_worker_kill_waits_with_timeout_and_handles_errors() -> None:
    worker = QloomRustWorker(binary_path=Path("/nonexistent/qloom-rs"))

    proc_timeout = _make_mock_proc()
    proc_timeout.wait.side_effect = [
        subprocess.TimeoutExpired(cmd="qloom-rs", timeout=1.0),
        subprocess.TimeoutExpired(cmd="qloom-rs", timeout=2.0),
    ]
    worker._proc = proc_timeout
    worker.close()
    assert worker._proc is None
    proc_timeout.terminate.assert_called_once()
    proc_timeout.kill.assert_called_once()
    assert proc_timeout.wait.call_args_list[0].kwargs == {"timeout": 1.0}
    assert proc_timeout.wait.call_args_list[1].kwargs == {"timeout": 2.0}

    proc_lookup_err = _make_mock_proc()
    proc_lookup_err.terminate.side_effect = ProcessLookupError("gone")
    proc_lookup_err.kill.side_effect = ProcessLookupError("gone")
    proc_lookup_err.wait.side_effect = OSError("already reaped")
    worker._proc = proc_lookup_err
    worker.close()
    assert worker._proc is None
    proc_lookup_err.kill.assert_called_once()
    proc_lookup_err.wait.assert_called_once_with(timeout=2.0)
