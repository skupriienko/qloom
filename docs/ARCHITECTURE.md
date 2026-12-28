# Architecture: qloom (`QLOOM/2.0` & `QLOOM/1.0`)

This document specifies the 6-plane algebraic state AST, static 10-law verifier (`LAW_01`–`LAW_10`), progressive `L4 -> L0` compaction pipeline, Bernstein race-free wave scheduler, dual-plane Python/Rust architecture, and AIAG-VDA FMEA for `qloom` (`v2.0.5`).

---

## 1. Architectural Overview

`qloom` is a **zero-runtime-dependency Python (`>=3.10`) codec, static verifier, and wave planner** (`dependencies = []` in `pyproject.toml`) with an optional `#![forbid(unsafe_code)]` Pure Safe Rust worker. It unifies mission constraints (`@charter`), epistemic claims (`@lattice`), causal execution DAGs (`@weave`), safe tool contracts (`@contracts`), taint-quarantined blobs (`@vault`), and hot session state (`@pulse`) inside one cryptographically sealed `.qloom` packet.

---

## 2. End-to-End Verification, Compaction & Wave Pipeline

```text
  Raw UTF-8 .qloom Packet (QLOOM/1.0 or QLOOM/2.0)
                 |
                 v
  [Stage 1] codec.py — parse_qloom()
                 |     - Header (~=, id, tier L0..L4, state, parent, epoch, admin)
                 |     - 6 Planes: @charter, @lattice, @weave, @contracts, @vault, @pulse
                 v
  [Stage 2] ast_nodes.py — QloomDocument AST
                 |     - Typed nodes, spin=Z|S, face=R|V, weight=fine|medium|thick
                 |     - Relation tables with ^count, ^sum, ^net, ^tol, ^quota
                 v
  [Stage 3] verifier.py — verify_qloom() [LAW_01..LAW_10]
                 |     - LAW_01: SHA-256 knot seal (=~ knot="qloom-<12hex>")
                 |     - LAW_03: CWE-78 safe witness_argv & rollback_argv lists
                 |     - LAW_04: Taint lattice (@vault T2/T3 isolated from T0/T1)
                 |     - LAW_05: Bernstein R/W disjointness in @weave mode=share
                 |     - LAW_06/07/09/10: Acyclic DAG, 8KB ceiling, math, MAX_WORKING_ROWS
                 v
  [Stage 4] Operations & Dual-Plane Execution
                 |---> project_qloom(doc, "L4".."L0")  (progressive compaction + parent=)
                 |---> plan_weave_waves(doc)            (Bernstein-safe parallel waves)
                 |---> compat.py: link_qlooms()         (federated hub rollup)
                 |---> rust_core/                       (Pure Safe Rust + Python fallback)
                 v
  [Stage 5] Surfaces: Python API | cli.py | mcp_server.py (5 tools, Stdio JSON-RPC 2.0)
```

---

## 3. Core Module Responsibilities (`src/qloom/`)

| Module | Key Symbols / Responsibility |
| :--- | :--- |
| `src/qloom/codec.py` | `parse_qloom()`, serializer, header/footer handling, 6-plane parser, and bounded pure-stdlib syntax checks (no alias-bomb or XXE surface). |
| `src/qloom/ast_nodes.py` | Frozen/typed AST dataclasses (`QloomDocument`, plane nodes, `AgentState`, lock/contract/vault/relation definitions). |
| `src/qloom/verifier.py` | `verify_qloom()` enforcing `LAW_01`–`LAW_08` (`1.0`) and `LAW_01`–`LAW_10` (`2.0`), taint isolation, Bernstein `R`/`W` hazards, and inline math invariants. |
| `src/qloom/compat.py` | `upgrade_qloom_to_v2()`, `downgrade_quipu_to_v1()`-style version shims, progressive compaction (`project_qloom`), and `link_qlooms()` hub federation. |
| `src/qloom/cli.py` | `qloom` CLI entrypoint (`pyproject.toml` script) for verify, project, plan-waves, draw, and JSON receipts. |
| `src/qloom/mcp_server.py` | Stdio JSON-RPC 2.0 MCP server exposing 5 deterministic tools (`verify`, `project`, `plan_waves`, `draw`, `link`). |
| `src/qloom/rust_core/` | Optional `#![forbid(unsafe_code)]` Rust worker bridge with exact 1:1 pure-Python fallback parity. |

---

## 4. The 6 Planes & Static Safety Laws

1. **`@charter`:** Immutable `T0` mission goal, `forbid` locks, spend/size budgets (`tokens<=`, `chars<=`, `cost_usd<=`, `retries<=`, `tol_pct<=`), and `<= 8,000`-character ceiling (`LAW_07`).
2. **`@lattice`:** Columnar epistemic claims (`verified`, `inferred`, `tentative`, `superseded`) with `T0`–`T3` trust tiers, acyclic `supersedes:ref?` links (`LAW_06`), and `^count`/`^sum`/`^net`/`^tol`/`^quota` assertions (`LAW_09`).
3. **`@weave`:** Execution DAG supporting `inherit`/`share`/`branch` modes, read-only `spin=Z`, shadow/canary `face=V`, model-weight hints (`fine`/`medium`/`thick`), and **Bernstein disjointness** (`W_i ∩ W_j = ∅`, `R_i ∩ W_j = ∅`, `W_i ∩ R_j = ∅` under `LAW_05`).
4. **`@contracts`:** Verification clauses requiring structured `witness_argv` lists (`CWE-78` defense under `LAW_03`), bounded `timeout_s` (`1..86,400s`), and saga `rollback_argv` (`LAW_10`).
5. **`@vault`:** Out-of-band quarantine for untrusted `T2`/`T3` blobs so trusted `T0`/`T1` plans, contracts, and `@pulse.focus` never consume tainted data (`LAW_04`).
6. **`@pulse`:** Hot execution cursor (`focus`), single-line `filament`, `signals`, `next`, and `blockers` preserved across every `L4 -> L0` compaction step.

---

## 5. Progressive Compaction (`L4 -> L0`)

- **`L4`:** Full 6-plane packet (complete audit and reasoning context).
- **`L3`:** Drops `superseded` claims from `@lattice` while preserving active provenance.
- **`L2`:** Drops `T2`/`T3` claims and `@vault` blobs to prevent untrusted carry-over.
- **`L1`:** Drops `@weave` and `@contracts` for compact executive summaries.
- **`L0`:** Retains `@charter` + `@pulse` only, chained via cryptographic `parent=` knot to the source packet.

---

## 6. AIAG-VDA Failure Mode & Effects Analysis (FMEA)

| Failure Mode | Potential Effect | Root Cause | Severity | Mitigation | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Concurrent file write race | Silent overwrite in swarm | Overlapping `W`/`R` sets in `mode=share` | Critical | Bernstein check (`LAW_05`) + `plan_weave_waves()` | Concurrency tests |
| Prompt injection into plan | Compromised tool execution | `T0`/`T1` node references `@vault` `T3` | Critical | Static taint lattice (`LAW_04`) | Security tests |
| Shell command injection | Arbitrary code exec (`CWE-78`) | Raw string in `witness_argv` | Critical | Strict `argv` list enforcement (`LAW_03`) | Static law tests |
| Lossy compaction cliff | Dropped mission constraint | Naive history truncation | High | `project_qloom()` preserves `@charter` + `@pulse` + `parent=` | Compaction tests |
| Runaway agent spend/loops | Budget exhaustion | Unbounded retries or tokens | High | `@charter` budget locks + `timeout_s` (`LAW_10`) | Boundary tests |
| Post-handoff tampering | Corrupted state packet | Modified body byte after seal | Critical | SHA-256 knot seal (`LAW_01`) | Tamper tests |
| Shadow node side effect | Canary mutates prod state | Write on `face=V` in `mode=share` | High | `LAW_05` forbids writes on `face=V` | Unit tests |
| Rust/Python parity drift | Divergent law verdicts | Single-plane edit | High | Shared fixture suite across `rust_core/` | CI parity gate |

---

## 7. Related Documentation

- [README](../README.md) — overview, 6-plane summary, use cases, and installation
- [Formal Specification](SPECIFICATION.md) — complete grammar, `LAW_01`–`LAW_10`, and wire protocol
- [Concise Spec](spec.md) — quick reference
- [Examples](EXAMPLES.md) — runnable `.qloom` swarm packets and compaction flows
- [Competitive Research](COMPETITIVE_RESEARCH.md) — comparison vs LangGraph, CrewAI, AutoGen, and Temporal

---

## 8. Wire Grammar & Verification Exit Codes

| Exit Code | Meaning | Action |
| :--- | :--- | :--- |
| `0` | All applicable static laws (`LAW_01`–`LAW_10`) passed and knot seal verified | Safe to consume or hand off |
| `1` | One or more static safety, taint, Bernstein, or seal violations detected | Block execution; inspect JSON diagnostics |
| `2` | Syntax / header parse error or malformed CLI argument | Fix `.qloom` wire structure before retry |

## 9. Deployment & Integration Modes

- **Local CLI Gate:** Run `qloom verify <file.qloom> --json` in pre-commit hooks or CI pipelines before dispatching parallel workers.
- **Python SDK:** Import `parse_qloom`, `verify_qloom`, `project_qloom`, and `plan_weave_waves` directly inside Python `>=3.10` orchestrators.
- **Stdio MCP Server:** Register `qloom` MCP tools in any compliant agent host so subagents can validate, compact, and wave-plan packets without shell access.
- **Optional Safe Rust Acceleration:** Build `rust/` (`#![forbid(unsafe_code)]`) for hot-path verification with identical fallback parity when unbuilt.
