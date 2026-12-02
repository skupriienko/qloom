# Usage and Examples

## Python API

```python
import qloom

doc = qloom.sample_qloom(version="QLOOM/2.0")
wire = qloom.dump(doc)
report = qloom.verify_qloom(wire)
assert report["valid"] is True

waves = qloom.plan_weave_waves(doc)
l0 = qloom.project_qloom(doc, "L0")
print(qloom.draw(wire))
```

## CLI

```bash
qloom sample --version QLOOM/2.0
qloom verify --file examples/agent_handoff_v2.qloom --json
qloom project --file examples/agent_handoff_v2.qloom --tier L0
qloom draw --file examples/parallel_swarm_weave.qloom
qloom waves --file examples/parallel_swarm_weave.qloom --json
qloom mcp
```

## Rust Accelerator Control

`qloom` automatically uses `rust/target/release/qloom-rs` when present. To force the pure-Python fallback:

```bash
QLOOM_DISABLE_RUST=1 python examples/01_quickstart.py
```

## Runnable Examples

See [examples/README.md](../examples/README.md) for the three Python example scripts (`01_quickstart.py`, `02_real_world_pipeline.py`, `03_edge_cases_and_benchmark.py`) and four `.qloom` fixtures.
