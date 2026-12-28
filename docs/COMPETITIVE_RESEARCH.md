# Competitive Research: qloom (`QLOOM/2.0` & `QLOOM/1.0`)

**Document Type:** Ecosystem, Concurrency Theory, and Agent-State Literature Analysis  
**Target System:** `qloom` — zero-dependency Python (`>=3.10`) + optional `#![forbid(unsafe_code)]` Rust 6-plane algebraic agent state format, Bernstein DAG wave planner, taint quarantine verifier, progressive `L4 -> L0` compactor, and SHA-256 knot-sealed handoff packet (`.qloom`).

---

## 1. Executive Summary

Production multi-agent systems fail at three recurring boundaries: **state handoff** (free-form chat histories lose typed constraints), **concurrent execution** (parallel coding/research agents collide on shared files without read/write partitioning), and **long-horizon compaction** (repeated summarization hits the "Compaction Cliff," silently dropping safety policies and invariants).

Established frameworks—**LangGraph**, **CrewAI**, **AutoGen** (and Microsoft Agent Framework / AG2), and **Temporal**—excel at runtime execution loops, LLM provider integrations, durable event replay, and distributed retries. However, none of them define a **portable, human-readable, statically verified `.qloom` state artifact** that enforces Bernstein concurrency (`R`/`W` disjointness), information-flow taint quarantine (`T0`–`T3`), `CWE-78`-safe `argv` contracts, inline ledger math, and SHA-256 knot seals offline with zero runtime dependencies.

`qloom` fills that exact substrate layer: it can be verified in sub-millisecond CI/CD gates before any agent mutates a workspace, and its sealed packets can be handed off cleanly across heterogeneous harnesses or runtimes.

---

## 2. Key Research Findings

1. **Multi-agent runtimes split sharply on state modeling and checkpointing.** LangGraph models state as an explicit typed directed cyclic graph (DCG) with superstep checkpointing (`MemorySaver`, `PostgresSaver`) and time-travel debugging; CrewAI centers on role-based task delegation and *CrewAI Flows* with short/long/entity memory; AutoGen stores state primarily as conversational message histories (with core development transitioning toward Microsoft Agent Framework and community fork AG2).
   - Sources: https://github.com/langchain-ai/langgraph , https://github.com/crewAIInc/crewAI , https://github.com/microsoft/autogen
2. **Long-horizon agents suffer from the "Compaction Cliff" when history is summarized uniformly.** 2025–2026 arXiv research shows that repeated lossy LLM summarization silently erases rigid compliance rules and safety constraints. *Knowledge Triage* (deterministic verbatim preservation of typed rules) and *StateMem* (explicit supersession tracking) demonstrate that typed, layered preservation beats flat chat-history trimming—directly motivating `qloom`'s `L4 -> L0` projection with `@charter`, `@pulse`, and `supersedes:ref?`.
   - Sources: https://arxiv.org/abs/2502.19559 , https://arxiv.org/abs/2509.04438 , https://arxiv.org/abs/2601.04170
3. **Information-flow control (IFC) and taint tracking are essential for agent security.** Because LLM agents ingest untrusted external content and pass it across tools and sessions, recent work such as **NeuroTaint** (`arXiv:2604.23374`), **FIDES**, and **MASIF** applies explicit confidentiality/integrity labels to stop untrusted strings from escalating into privileged actions. `qloom` encodes this statically via `@vault` (`T2`/`T3`) and `LAW_04_TAINT_LATTICE`.
   - Sources: https://arxiv.org/abs/2604.23374
4. **Classical Bernstein conditions (1966) eliminate parallel multi-agent file races.** Two tasks execute race-free in parallel if and only if $W_1 \cap W_2 = \emptyset$, $R_1 \cap W_2 = \emptyset$, and $W_1 \cap R_2 = \emptyset$. Encoding explicit `R={}`/`W={}` sets in `@weave mode=share` lets `plan_weave_waves()` pack conflict-free waves statically before launching subagents.
   - Sources: https://en.wikipedia.org/wiki/Bernstein%27s_conditions
5. **Command injection (`CWE-78`) and unbounded tool execution remain top agent failure modes.** Embedding raw shell strings in plans invites injection and hung subprocesses. Replacing shell strings with structured `witness_argv` / `rollback_argv` lists and bounded `timeout_s` (`LAW_03_SAFE_ARGV`, `LAW_10_LINEAGE_AND_SAGA_BOUNDS`) neutralizes this surface statically.
   - Sources: https://cwe.mitre.org/data/definitions/78.html
6. **Standardized Stdio MCP enables runtime-agnostic tool integration.** Exposing `verify`, `project`, `plan_waves`, `draw`, and `link` over the Model Context Protocol (`python-sdk`) allows any compliant agent host to validate `.qloom` packets without locking into one orchestration vendor.
   - Sources: https://github.com/modelcontextprotocol/python-sdk

---

## 3. Competitor Profiles

### 3.1 LangGraph (`langchain-ai/langgraph`)

- **Architecture:** Stateful graph orchestration runtime supporting cyclic execution, conditional edges, reducer functions, human-in-the-loop interrupts, and durable checkpointers (`PostgresSaver`).
- **Strengths:** Best-in-class runtime checkpointing, branching control flow, and time-travel debugging for backend agent workflows.
- **Gaps vs `qloom`:** Heavy runtime dependency stack; does not enforce Bernstein `R`/`W` disjointness across parallel file writes, static taint quarantine (`T0`–`T3`), `CWE-78` `argv` checks, or SHA-256 knot-sealed `.qloom` files.
- **Source:** https://github.com/langchain-ai/langgraph

### 3.2 CrewAI (`crewAIInc/crewAI`)

- **Architecture:** Role-based multi-agent orchestration with sequential/hierarchical crews and event-driven *CrewAI Flows*.
- **Strengths:** Fast prototyping of role-based agent teams (Researcher -> Writer -> Editor) with built-in memory abstractions.
- **Gaps vs `qloom`:** Implicit task context passing lacks formal static verification laws, taint isolation, or deterministic `L4 -> L0` compaction provenance chains.
- **Source:** https://github.com/crewAIInc/crewAI

### 3.3 AutoGen (`microsoft/autogen`)

- **Architecture:** Conversational multi-agent framework (`RoundRobinGroupChat`, `SelectorGroupChat`) where state lives primarily inside message histories. Core Microsoft development transitioned toward Microsoft Agent Framework while community fork AG2 continues maintenance.
- **Strengths:** Natural fit for open-ended collaborative dialogues and exploratory coding loops.
- **Gaps vs `qloom`:** High risk of conversational drift and token bloat in group chats; lacks static concurrency wave planning, taint quarantine, and SHA-256 sealed state packets.
- **Source:** https://github.com/microsoft/autogen

### 3.4 Temporal (`temporalio/temporal`)

- **Architecture:** Distributed durable-execution engine using deterministic workflow replay, persistent event histories, task queues, and automatic activity retries.
- **Strengths:** Production-grade fault tolerance, horizontal scaling, and long-running saga orchestration across distributed services.
- **Gaps vs `qloom`:** Requires a dedicated server cluster and SDK integration; overkill for local zero-dependency static packet verification, LLM taint labeling, and `<= 8,000`-char context compaction.
- **Source:** https://github.com/temporalio/temporal

---

## 4. Multi-Dimensional Comparison Matrix

| Dimension | `qloom` (`QLOOM/2.0`) | `LangGraph` | `CrewAI` | `AutoGen` | `Temporal` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **6-plane algebraic state AST** | Yes | TypedDict/Pydantic | Task ctx | Chat log | Workflow code |
| **Bernstein `R`/`W` wave planning** | Yes (`LAW_05`) | Manual edges | Manager/seq | Chat turn | Manual signals |
| **Taint quarantine (`T0..T3`, `@vault`)** | Yes (`LAW_04`) | No | No | No | No |
| **`CWE-78` safe `argv` + rollback** | Yes (`LAW_03`/`10`) | Custom code | Custom code | Custom code | Activity retry |
| **Progressive `L4 -> L0` compaction** | Yes (`parent=`) | Checkpoints | Memory store | Trim/summary | Replay |
| **Inline ledger math (`^count`, `^tol`)** | Yes (`LAW_09`) | No | No | No | No |
| **Built-in SHA-256 knot seal (`=~`)** | Yes (`LAW_01`) | No | No | No | No |
| **8KB CLI hook ceiling (`LAW_07`)** | Built-in | No | No | No | No |
| **Runtime dependency footprint** | `0` (stdlib) | Heavy | Heavy | Heavy | Server cluster |
| **Stdio MCP server** | 5 tools built-in | Separate | Separate | Separate | Separate |

---

## 5. When Competitors Are Strictly Superior

- Choose **LangGraph** when running stateful backend LLM loops requiring durable Postgres checkpointing, conditional graph routing, and interactive human-in-the-loop pauses.
- Choose **CrewAI** when prototyping role-based business automations quickly with high-level crew abstractions and managed memory.
- Choose **AutoGen** (or Microsoft Agent Framework / AG2) when building open-ended conversational multi-agent exploration or Azure-native enterprise agents.
- Choose **Temporal** when operating distributed, multi-node durable workflows requiring cluster-wide fault tolerance, task queues, and multi-week timers.

---

## 6. Verified Primary Sources

- https://github.com/langchain-ai/langgraph
- https://github.com/crewAIInc/crewAI
- https://github.com/microsoft/autogen
- https://github.com/temporalio/temporal
- https://github.com/modelcontextprotocol/python-sdk
- https://cwe.mitre.org/data/definitions/78.html
- https://arxiv.org/abs/2502.19559
- https://arxiv.org/abs/2509.04438
- https://arxiv.org/abs/2601.04170
- https://arxiv.org/abs/2604.23374
- https://en.wikipedia.org/wiki/Bernstein%27s_conditions

---

## 7. Adoption Guidance & Hybrid Architecture

Many production teams pair **`qloom`** with an existing runtime orchestrator rather than treating them as mutually exclusive:

1. **Author and seal the plan in `.qloom`:** Define `@charter` constraints, `@weave mode=share` read/write sets, `@contracts` safe `argv` witnesses, and `@vault` taint boundaries.
2. **Gate statically in CI or pre-dispatch:** Run `verify_qloom()` and `plan_weave_waves()` in sub-millisecond time before spawning any agent or mutating any file.
3. **Execute waves inside your runtime of choice:** Hand each conflict-free wave to LangGraph, CrewAI, AutoGen, or Temporal for LLM calls, distributed queues, and durable retries.
4. **Compact deterministically at session boundaries:** Run `project_qloom(doc, "L2")` or `project_qloom(doc, "L0")` to carry `@charter`, `@pulse`, and the cryptographic `parent=` seal into the next session without hitting the Compaction Cliff.

---

## 8. Benchmark & Verification Posture

`qloom` publishes zero fabricated competitor throughput figures. Local verification focuses on:

- **Determinism:** Identical `.qloom` packets produce bit-identical `SHA-256` knots and wave partitions across runs and Python/Rust planes.
- **Law Coverage:** All 10 static laws (`LAW_01`–`LAW_10`) are exercised by unit, integration, property, and adversarial fixture tests.
- **Wire Ceiling Compliance:** Progressive projection guarantees compacted `L0`–`L2` handoffs stay within the `8,000`-character CLI hook budget (`LAW_07`).

---

## 9. Maintenance & Re-Evaluation Triggers

- Re-evaluate this comparison when **LangGraph**, **CrewAI**, **AutoGen / Microsoft Agent Framework**, or **Temporal** ship native Bernstein `R`/`W` wave planning, static taint lattices, or cryptographically sealed portable state artifacts.
