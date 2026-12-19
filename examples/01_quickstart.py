"""Quickstart example: build, seal, verify, project, and render a QLOOM/2.0 packet."""

from __future__ import annotations

import qloom


def main() -> None:
    doc = qloom.sample_qloom(version="QLOOM/2.0")
    wire = qloom.dump(doc)

    report = qloom.verify_qloom(wire)
    assert report["valid"] is True, report["findings"]  # noqa: S101

    l0_doc = qloom.project_qloom(doc, "L0")
    assert doc.seal is not None  # noqa: S101
    assert l0_doc.parent == doc.seal.knot  # noqa: S101

    waves = qloom.plan_weave_waves(doc)
    print(f"Verified {doc.doc_id} ({len(report['laws_checked'])} laws), waves={waves}")
    print(qloom.draw(wire))


if __name__ == "__main__":
    main()
