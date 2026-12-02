"""Property-based tests using Hypothesis for qloom sealing, roundtrips, and waves."""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

import qloom
from qloom.ast_nodes import AgentState, NodeLifecycle, Spin, WeaveNode, WorkspaceMode
from qloom.rust_core import (
    compute_seal_hex,
    compute_seal_hex_py,
    plan_waves_fast,
    plan_waves_py,
)


@given(body=st.text(max_size=500), prefix=st.sampled_from(["qloom", "quipu"]))
@settings(max_examples=40, deadline=None)
def test_property_rust_python_seal_equivalence(body: str, prefix: str) -> None:
    rust_res = compute_seal_hex(body, prefix)
    py_res = compute_seal_hex_py(body, prefix)
    assert rust_res == py_res
    assert len(rust_res[1]) == 64
    assert rust_res[0] == f"{prefix}-{rust_res[1][:12]}"


@given(tier=st.sampled_from(["L0", "L1", "L2", "L3", "L4"]))
@settings(max_examples=15, deadline=None)
def test_property_projection_always_valid_and_parses(tier: str) -> None:
    doc = qloom.sample_qloom(version="QLOOM/2.0")
    projected = qloom.project_qloom(doc, tier)
    wire = qloom.dump(projected)
    reparsed = qloom.parse_qloom(wire)
    assert reparsed.tier.value == tier
    assert qloom.verify_qloom(wire)["valid"] is True


@given(
    writes_a=st.lists(st.sampled_from(["a.py", "b.py", "c.py"]), max_size=3),
    writes_b=st.lists(st.sampled_from(["a.py", "b.py", "c.py"]), max_size=3),
)
@settings(max_examples=30, deadline=None)
def test_property_wave_planner_rust_python_parity(writes_a: list[str], writes_b: list[str]) -> None:
    nodes = [
        WeaveNode(
            node_id="n1",
            spin=Spin.S,
            state=AgentState.EXECUTING.value,
            lifecycle=NodeLifecycle.PENDING,
            writes=writes_a,
        ),
        WeaveNode(
            node_id="n2",
            spin=Spin.S,
            state=AgentState.EXECUTING.value,
            lifecycle=NodeLifecycle.PENDING,
            writes=writes_b,
        ),
    ]
    assert plan_waves_fast(nodes, WorkspaceMode.SHARE) == plan_waves_py(nodes, WorkspaceMode.SHARE)
