"""Integration tests for CLI commands and multi-stage QLOOM workflows."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import qloom
from qloom.rust_core import find_qloom_rs_binary


def test_cli_verify_draw_and_plan_waves_end_to_end(tmp_path: Path) -> None:
    doc = qloom.sample_qloom(version="QLOOM/2.0")
    qloom_file = tmp_path / "workflow.qloom"
    qloom_file.write_text(qloom.dump(doc), encoding="utf-8")

    verify_proc = subprocess.run(
        [sys.executable, "-m", "qloom.cli", "verify", "--file", str(qloom_file), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert verify_proc.returncode == 0
    payload = json.loads(verify_proc.stdout)
    assert payload["valid"] is True

    draw_proc = subprocess.run(
        [sys.executable, "-m", "qloom.cli", "draw", "--file", str(qloom_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert draw_proc.returncode == 0
    assert doc.doc_id in draw_proc.stdout


def test_qloom_rs_version_flag() -> None:
    bin_path = find_qloom_rs_binary()
    assert bin_path is not None
    proc = subprocess.run(
        [str(bin_path), "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert proc.stdout.strip().startswith("qloom-rs ")


def test_v1_upgrade_distill_and_hub_linking_workflow() -> None:
    v1_doc = qloom.sample_qloom_v1()
    v2_doc = qloom.upgrade_qloom_to_v2(v1_doc)
    assert qloom.is_qloom_v2(v2_doc)

    handoff = qloom.distill_qloom_handoff(v2_doc, tier="L2")
    assert handoff.tier.value == "L2"
    assert qloom.verify_qloom(qloom.dump(handoff))["valid"] is True

    hub = qloom.link_qlooms(
        {"v1": v1_doc, "v2": v2_doc},
        hub_id="SwarmHub",
        doc_id="integration.hub",
    )
    hub_wire = qloom.dump(hub)
    assert qloom.verify_qloom(hub_wire)["valid"] is True
    assert qloom.plan_weave_waves(hub_wire) == [["n_hub_sync"]]
