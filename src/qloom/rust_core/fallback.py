"""Pure-Python 1:1 fallback implementations for qloom.rust_core."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

from qloom.ast_nodes import NodeLifecycle, WeaveNode, WorkspaceMode

_ACTIVE_LIFECYCLES = (NodeLifecycle.PENDING, NodeLifecycle.ACTIVE)


def compute_seal_hex_py(body: str, prefix: str) -> tuple[str, str]:
    """Computes (knot, sha256_hex) over canonical body text in pure Python."""
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    return f"{prefix}-{digest[:12]}", digest


def _nodes_conflict_py(n1: WeaveNode, n2: WeaveNode, mode: WorkspaceMode) -> bool:
    if mode != WorkspaceMode.SHARE:
        return False
    if n1.lifecycle not in _ACTIVE_LIFECYCLES or n2.lifecycle not in _ACTIVE_LIFECYCLES:
        return False
    r1 = {r.strip() for r in n1.reads if r.strip()}
    w1 = {w.strip() for w in n1.writes if w.strip()}
    r2 = {r.strip() for r in n2.reads if r.strip()}
    w2 = {w.strip() for w in n2.writes if w.strip()}
    return bool((w1 & w2) or (r1 & w2) or (w1 & r2))


def plan_waves_py(nodes: Sequence[WeaveNode], mode: WorkspaceMode) -> list[list[str]]:
    """Schedules WeaveNodes into dependency- and Bernstein-safe parallel waves."""
    pending_map = {n.node_id: n for n in nodes}
    completed: set[str] = set()
    waves: list[list[str]] = []

    while pending_map:
        ready = sorted(
            nid for nid, node in pending_map.items() if all(d in completed for d in node.deps)
        )
        if not ready:
            raise ValueError(
                f"Cycle or missing dependency blocks @weave nodes: {sorted(pending_map)}"
            )
        wave: list[str] = []
        for nid in ready:
            cand = pending_map[nid]
            if not any(_nodes_conflict_py(cand, pending_map[w], mode) for w in wave):
                wave.append(nid)
        for nid in wave:
            completed.add(nid)
            pending_map.pop(nid)
        waves.append(wave)
    return waves
