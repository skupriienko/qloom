"""Fuzzing harnesses using atheris.FuzzedDataProvider for qloom parser and worker."""

from __future__ import annotations

import pytest

import qloom
from qloom.ast_nodes import QloomSyntaxError
from qloom.rust_core import compute_seal_hex, compute_seal_hex_py

atheris = pytest.importorskip("atheris")


def fuzz_one_input(data: bytes) -> None:
    """Single-input Atheris fuzz target for parse_qloom and compute_seal_hex."""
    fdp = atheris.FuzzedDataProvider(data)
    text = fdp.ConsumeUnicodeNoSurrogates(256)
    try:
        doc = qloom.parse_qloom(text)
    except (QloomSyntaxError, ValueError):
        return
    wire = qloom.dump(doc)
    assert isinstance(wire, str)


def test_fuzz_harness_deterministic_seeds() -> None:
    seeds = [
        b"",
        b'~= QLOOM/2.0 id="seed"\n',
        b"\x00\xff\xfe\xfdinvalid-utf8-and-binary",
        qloom.dump(qloom.sample_qloom()).encode("utf-8"),
    ]
    for seed in seeds:
        fuzz_one_input(seed)
        fdp = atheris.FuzzedDataProvider(seed)
        body = fdp.ConsumeUnicodeNoSurrogates(128)
        assert compute_seal_hex(body, "qloom") == compute_seal_hex_py(body, "qloom")
