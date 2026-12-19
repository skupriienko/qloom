"""Edge cases and micro-benchmark: tamper detection, cycle rejection, and Rust parity."""

from __future__ import annotations

import time

import qloom
from qloom.ast_nodes import AgentState, Spin, WeaveNode, WorkspaceMode
from qloom.rust_core import compute_seal_hex, compute_seal_hex_py, plan_waves_fast, plan_waves_py


def main() -> None:
    # 1. Tamper detection via SHA-256 knot seal
    doc = qloom.sample_qloom(version="QLOOM/2.0")
    wire = qloom.dump(doc)
    tampered = wire.replace("goal:", "goal: TAMPERED ", 1)
    tamper_report = qloom.verify_qloom(tampered)
    assert tamper_report["valid"] is False  # noqa: S101
    print("Tamper caught:", tamper_report["findings"][0]["law"])

    # 2. Cycle detection in Bernstein wave planner
    cyclic = [
        WeaveNode(node_id="a", spin=Spin.Z, state=AgentState.PLANNING.value, deps=["b"]),
        WeaveNode(node_id="b", spin=Spin.Z, state=AgentState.PLANNING.value, deps=["a"]),
    ]
    try:
        plan_waves_fast(cyclic, WorkspaceMode.SHARE)
    except ValueError as exc:
        print("Cycle caught:", exc)

    # 3. Rust vs Python parity & timing
    body = qloom.serialize_body(doc)
    t0 = time.perf_counter()
    for _ in range(50):
        rust_seal = compute_seal_hex(body, "qloom")
    t_rust = time.perf_counter() - t0

    t1 = time.perf_counter()
    for _ in range(50):
        py_seal = compute_seal_hex_py(body, "qloom")
    t_py = time.perf_counter() - t1

    assert rust_seal == py_seal  # noqa: S101
    assert plan_waves_fast(doc.weave.nodes, doc.weave.mode) == plan_waves_py(  # noqa: S101
        doc.weave.nodes, doc.weave.mode
    )
    print(f"50x seal: rust={t_rust * 1000:.2f}ms, python={t_py * 1000:.2f}ms (parity OK)")


if __name__ == "__main__":
    main()
