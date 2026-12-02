"""Mutation-readiness tests targeting qloom.compat edge cases and invariants."""

from __future__ import annotations

import pytest

import qloom
from qloom.ast_nodes import (
    QLOOM_V1,
    QLOOM_V2,
    AgentState,
    NodeLifecycle,
    Spin,
    WeaveNode,
    WorkspaceMode,
)


def test_compat_version_detection_and_predicates() -> None:
    v1 = qloom.sample_qloom_v1()
    v2 = qloom.sample_qloom(version=QLOOM_V2)

    assert qloom.detect_qloom_version(v1) == QLOOM_V1
    assert qloom.detect_qloom_version(v2) == QLOOM_V2
    assert qloom.is_qloom_v1(v1) is True
    assert qloom.is_qloom_v1(v2) is False
    assert qloom.is_qloom_v2(v2) is True
    assert qloom.is_qloom_v2(v1) is False

    v1_wire = qloom.dump(v1)
    v2_wire = qloom.dump(v2)
    assert qloom.detect_qloom_version(v1_wire) == QLOOM_V1
    assert qloom.detect_qloom_version(v2_wire) == QLOOM_V2


def test_upgrade_and_downgrade_preserve_id_and_validity() -> None:
    v1 = qloom.sample_qloom_v1()
    upgraded = qloom.upgrade_qloom_to_v2(v1, admin="working", tag="mut_tag", hub="TestHub")
    assert upgraded.version == QLOOM_V2
    assert upgraded.doc_id == v1.doc_id
    assert upgraded.hub == "TestHub"
    assert qloom.verify_qloom(qloom.dump(upgraded))["valid"] is True

    downgraded = qloom.downgrade_qloom_to_v1(upgraded)
    assert downgraded.version == QLOOM_V1
    assert downgraded.doc_id == upgraded.doc_id
    assert not downgraded.hub
    assert qloom.verify_qloom(qloom.dump(downgraded))["valid"] is True


def test_link_qlooms_requires_non_empty_and_aggregates_nodes() -> None:
    with pytest.raises(ValueError, match="at least one"):
        qloom.link_qlooms({})

    d1 = qloom.sample_qloom_v1()
    d2 = qloom.sample_qloom(version=QLOOM_V2)
    hub = qloom.link_qlooms({"s1": d1, "s2": d2}, hub_id="MutHub", doc_id="mut.hub")
    assert hub.doc_id == "mut.hub"
    assert hub.hub == "MutHub"
    packets_rel = hub.lattice.relations[0]
    assert len(packets_rel.rows) == 2


def test_plan_weave_waves_conflict_and_inherit_modes() -> None:
    doc = qloom.sample_qloom(version=QLOOM_V2)
    doc.weave.mode = WorkspaceMode.SHARE
    doc.weave.nodes = [
        WeaveNode(
            node_id="w1",
            spin=Spin.S,
            state=AgentState.EXECUTING.value,
            lifecycle=NodeLifecycle.PENDING,
            writes=["f.py"],
        ),
        WeaveNode(
            node_id="w2",
            spin=Spin.S,
            state=AgentState.EXECUTING.value,
            lifecycle=NodeLifecycle.PENDING,
            writes=["f.py"],
        ),
    ]
    assert qloom.plan_weave_waves(doc) == [["w1"], ["w2"]]

    doc.weave.mode = WorkspaceMode.BRANCH
    assert qloom.plan_weave_waves(doc) == [["w1", "w2"]]
