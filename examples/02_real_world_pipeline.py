"""Real-world pipeline: upgrade QLOOM/1.0, distill handoff, plan waves, and link hub."""

from __future__ import annotations

import qloom


def main() -> None:
    legacy_doc = qloom.sample_qloom_v1()
    v2_doc = qloom.upgrade_qloom_to_v2(
        legacy_doc,
        admin="working",
        tag="auth_migration",
    )
    handoff = qloom.distill_qloom_handoff(v2_doc, tier="L2", doc_id="service.auth.l2")
    assert qloom.verify_qloom(qloom.dump(handoff))["valid"] is True  # noqa: S101

    waves = qloom.plan_weave_waves(v2_doc)
    hub = qloom.link_qlooms(
        {"legacy": legacy_doc, "handoff": handoff},
        hub_id="ReleaseHub",
        doc_id="swarm.release.hub",
    )
    hub_wire = qloom.dump(hub)
    assert qloom.verify_qloom(hub_wire)["valid"] is True  # noqa: S101

    print(f"Upgraded waves: {waves}")
    print(f"Hub {hub.doc_id} sealed: {hub.seal.knot if hub.seal else 'none'}")


if __name__ == "__main__":
    main()
