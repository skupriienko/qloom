"""Unit tests for qloom.rust_core, SHA-256 sealing, and Bernstein wave planning."""

from __future__ import annotations

import os
from pathlib import Path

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
