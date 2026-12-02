# Architecture and Rationale

## Overview

`qloom` models AI agent state as a deterministic 6-plane algebraic document (`QloomDocument`) serialized in `.qloom` wire format (`QLOOM/2.0` and `QLOOM/1.0`):

1. `@charter`: Non-overridable `T0` mission goals, spend/retry budgets, and behavioral mandates.
2. `@lattice`: Columnar epistemic tables with modality (`verified`, `inferred`, `tentative`, `superseded`), trust tiers (`T0..T3`), and inline arithmetic assertions (`^count`, `^sum`, `^net`, `^tol`, `^quota`).
3. `@weave`: Execution DAG with `mode=inherit|share|branch`, `spin=Z|S`, `face=R|V`, `weight=fine|medium|thick`, and explicit `R={}` / `W={}` read/write path sets.
4. `@contracts`: Pre/post-condition verification clauses using `CWE-78`-safe `argv` lists, bounded `timeout_s`, and `rollback_argv` sagas.
5. `@vault`: Out-of-band quarantine for untrusted `T2/T3` payloads.
6. `@pulse`: Active execution cursor (`focus`), status `filament`, `signals`, `next`, and `blockers`.

## Safe Rust Accelerator (`qloom-rs`) & Python Fallback

- **Zero `unsafe` & Zero FFI**: `rust/` (`qloom-rs`) compiles with `#![forbid(unsafe_code)]`, zero external crates, and no `ctypes`/`cdylib`/`pyo3` bindings.
- **Length-Prefixed Pipe Protocol**: `qloom.rust_core.QloomRustWorker` spawns `qloom-rs --worker` over `stdin`/`stdout` with 4-byte big-endian length framing and UTF-8 payloads, guarded by a `threading.Lock` and cleaned up via `atexit`.
- **1:1 Pure-Python Fallback**: If `qloom-rs` is absent or `QLOOM_DISABLE_RUST=1` is set, `qloom.rust_core.fallback` provides identical FIPS 180-4 SHA-256 knot sealing and Bernstein wave planning using Python stdlib only.

## Design Trade-Offs

- **Subprocess Pipe vs Native Extension**: Isolates memory and avoids ABI/wheel fragility across Python versions while keeping pure-stdlib zero-dependency packaging intact.
- **Static 10-Law Gate**: Rejecting shell strings (`LAW_03`), taint leaks (`LAW_04`), and `R`/`W` write hazards (`LAW_05`) before execution prevents multi-agent race conditions and prompt-injection escalation.
