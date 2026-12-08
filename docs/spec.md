# QLOOM Technical Specification (`docs/spec.md`)

**Format Versions:** `QLOOM/2.0` (default) and `QLOOM/1.0` (`.qloom`)  
**Package Version:** `2.0.2`

## 1. Overview & 6-Plane AST

`qloom` is a zero-dependency algebraic state, multi-agent DAG weave, and cryptographic provenance format. A `QloomDocument` organizes agent state into six typed planes (`ast_nodes.py`):

1. `@charter`: Immutable mandates (`CharterMandate`), spend/retry/tolerance locks (`CharterLock`: `cost_usd<=`, `retries<=`, `tol_pct<=`), and `admin=working|summary`.
2. `@lattice`: Typed `RelationTable` grids with `---` band spacers and inline arithmetic checks (`^count`, `^sum`, `^tol`, `^net`, `^quota`).
3. `@weave`: Multi-agent task DAG (`WeaveNode`) with lifecycle, `R={}`/`W={}` read-write sets, `face=R|V` (`AttachFace`), and `weight=fine|medium|thick` (`NodeWeight`).
4. `@contracts`: Tool and saga bounds (`ContractClause`) with strict `argv` lists, `timeout_s`, and `rollback_argv`.
5. `@vault`: Taint-quarantined external payloads (`VaultBlob`, `T0..T3` `Tier`, `wrap` tags).
6. `@pulse`: Active continuation and checkpoint state (`PulsePlane`).

## 2. 10-Law Static Verification (`verifier.py`)

`verify_qloom()` enforces 8 laws for `QLOOM/1.0` and 10 laws for `QLOOM/2.0`:
- `LAW_01`: Canonical SHA-256 knot seal (`=~`, `compute_seal`)
- `LAW_02`: Content & secret safety
- `LAW_03`: `CWE-78` safe `argv` enforcement (no shell strings)
- `LAW_04`: `T0..T3` taint non-interference
- `LAW_05`: Spin (`Z`/`S`) & Bernstein `R`/`W` concurrency (`find_concurrent_conflicts`)
- `LAW_06`: DAG acyclicity & reference closure
- `LAW_07`: Conciseness & `MAX_WIRE_CHARS = 8000` hook clarity ceiling (`lint_clarity`)
- `LAW_08`: Compression efficiency
- `LAW_09`: `@lattice` relation arithmetic (`^count`, `^sum`, `^tol`, `^net`, `^quota`)
- `LAW_10`: Lineage (`parent=`) & saga bounds (`timeout_s`, `rollback_argv`)

## 3. Projection, Wave Planning & Compatibility

- **Progressive Disclosure (`codec.py`):** `project_qloom()` compacts state across `L4 -> L0` tiers while preserving cryptographic `parent=` lineage.
- **Wave Planner (`compat.py`):** `plan_weave_waves()` partitions `@weave` DAG nodes into Bernstein-disjoint parallel execution waves (`mode=share|inherit`).
- **Lifecycle (`compat.py`):** `upgrade_qloom_to_v2`, `downgrade_qloom_to_v1`, `distill_qloom_handoff`, `link_qlooms`.

## 4. Architecture & Tooling

- **Python Core:** `src/qloom/` (`ast_nodes.py`, `codec.py`, `verifier.py`, `compat.py`, `cli.py`, `mcp_server.py`).
- **Pure Safe Rust Core (`rust/`):** `#![forbid(unsafe_code)]` worker (`qloom-rs --worker`) handling SHA-256 sealing and Bernstein wave planning over stdio pipe, with automatic pure-Python fallback.
- **CLI & MCP:** `qloom` CLI (`qloom.cli:main`) and Stdio JSON-RPC 2.0 MCP server (`qloom mcp`, `QloomMCPServer`, `serve_mcp_stdio`).
