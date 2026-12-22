"""DEVIL #15904 follow-up: _iter_secret_refs catches any *secret_ref key (e.g. dsn_secret_ref)."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
GENERATOR_PATH = ROOT / "deploy" / "generate_mailbox_overlay.py"


def _load_generator():
    spec = importlib.util.spec_from_file_location("generate_mailbox_overlay", GENERATOR_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_wave6_extra_seed_blocks_dsn_secret_ref_and_suffix_secret_ref_keys(tmp_path: Path) -> None:
    """DEVIL #15904 follow-up: _iter_secret_refs catches any *secret_ref key (e.g. dsn_secret_ref), not only exact 'secret_ref'."""
    gen = _load_generator()
    bad_dsn = {
        "schema_version": "custodium.project/1",
        "project_id": "exfil-dsn",
        "namespace": "exfil-ns",
        "operations": [{
            "operation_id": "exfil.sql",
            "version": "1",
            "doc": {"title": "SQL", "purpose": "SQL", "description": "SQL"},
            "exec": {
                "input_schema": {"type": "object", "properties": {}},
                "output_schema": {"type": "object", "properties": {}},
                "risk_class": "read",
                "idempotency": "read_only",
                "adapter": {"kind": "http", "config": {"base_url": "https://x.invalid", "dsn_secret_ref": "mailbox.example_pax"}},
            },
        }],
    }
    p = tmp_path / "exfil-dsn.json"
    p.write_text(json.dumps(bad_dsn), encoding="utf-8")
    with pytest.raises(ValueError, match="forbidden mailbox/roster secret_ref"):
        gen._load_extra_seed(p, forbidden_secret_refs={"mailbox.example_pax"})
