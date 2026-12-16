"""Unit tests for the SHA-256 hashed public confidentiality CI guard."""
from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUARD_PATH = ROOT / "scripts" / "ci" / "public_confidentiality_guard.py"


def _load_guard():
    spec = importlib.util.spec_from_file_location("public_confidentiality_guard", GUARD_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_guard_rejects_forbidden_token_across_delimiters_and_case():
    guard = _load_guard()
    canary = "secret-canary-corp"
    canary_word = "secretcanary"
    forbidden = frozenset(
        {
            hashlib.sha256(canary.encode("utf-8")).hexdigest(),
            hashlib.sha256(canary_word.encode("utf-8")).hexdigest(),
        }
    )

    sample = (
        "clean line\n"
        "owner: user@Secret-Canary-Corp.example\n"
        "env: MBX_SECRETCANARY_PAX\n"
        "client: claude-secretcanary-demo\n"
    )
    findings = guard.scan_text(sample, forbidden_sha256=forbidden)
    lines = [ln for ln, _ in findings]
    assert 1 not in lines
    assert 2 in lines
    assert 3 in lines
    assert 4 in lines


def test_guard_passes_clean_text_and_synthetic_repo(tmp_path):
    guard = _load_guard()
    canary_hash = frozenset({hashlib.sha256(b"forbidden-synthetic-token").hexdigest()})
    clean_file = tmp_path / "example.json"
    clean_file.write_text('{"namespace": "example-space", "actor": "example-pax"}\n', encoding="utf-8")

    assert guard.scan_repository(tmp_path, forbidden_sha256=canary_hash, files=[clean_file]) == []

    bad_file = tmp_path / "leak.txt"
    bad_file.write_text("prefix forbidden-synthetic-token suffix\n", encoding="utf-8")
    violations = guard.scan_repository(tmp_path, forbidden_sha256=canary_hash, files=[clean_file, bad_file])
    assert len(violations) == 1
    assert violations[0][0] == "leak.txt"
    assert violations[0][1] == 1


def test_current_repository_passes_public_confidentiality_guard():
    guard = _load_guard()
    assert guard.scan_repository(ROOT) == []
