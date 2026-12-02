# QLOOM Examples

## Runnable Python Scripts

- `01_quickstart.py`: Seal, verify, project (`L4 -> L0`), plan waves, and render ASCII output.
- `02_real_world_pipeline.py`: Upgrade `QLOOM/1.0 -> QLOOM/2.0`, distill handoff, and link a federated hub.
- `03_edge_cases_and_benchmark.py`: Tamper detection, cyclic dependency rejection, and Rust vs Python parity benchmark.

Run any script from the repository root:

```bash
python examples/01_quickstart.py
python examples/02_real_world_pipeline.py
python examples/03_edge_cases_and_benchmark.py
```

## `.qloom` Wire Fixtures

- `agent_handoff_v2.qloom`: 6-plane `QLOOM/2.0` handoff with `@vault` quarantine and `@contracts` rollback.
- `parallel_swarm_weave.qloom`: Bernstein-disjoint parallel swarm with `@lattice` ledger assertions.
- `context_projected_l0.qloom`: Minimal `L0` envelope chained via `parent=`.
- `legacy_v1_compat.qloom`: `QLOOM/1.0` packet for backward-compatibility workflows.
