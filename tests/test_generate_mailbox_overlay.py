"""Tests for deploy/generate_mailbox_overlay.py (25-op catalog & custodium.admitted-overlay/1 parity)."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from custodium import overlay_admission, policy_admission, seed_admission
from custodium.catalog import Catalog

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "deploy" / "examples"
GENERATOR_PATH = ROOT / "deploy" / "generate_mailbox_overlay.py"


def _load_generator():
    spec = importlib.util.spec_from_file_location("generate_mailbox_overlay", GENERATOR_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_generate_mailbox_overlay_deterministic_25_ops_and_admitted_overlay_v1(tmp_path, monkeypatch):
    gen = _load_generator()
    out1 = tmp_path / "run1"
    out2 = tmp_path / "run2"

    example_admitted_by = (
        "DEVIL-Arcana m3-stage-a-review-20261214 addendum 22:25Z "
        "(collective-mailbox 8ccd97c511); Mail M3 25-op catalog (Pax-Arcana #13901)"
    )

    s1 = gen.generate_overlay(
        EXAMPLES / "mailbox-roster.example.json",
        out1,
        oauth_pairs_path=EXAMPLES / "oauth_pairs.json",
        pages_seed_path=EXAMPLES / "seed" / "projects" / "pages-arcana.json",
        seed_admitted_by=example_admitted_by,
    )
    s2 = gen.generate_overlay(
        EXAMPLES / "mailbox-roster.example.json",
        out2,
        oauth_pairs_path=EXAMPLES / "oauth_pairs.json",
        pages_seed_path=EXAMPLES / "seed" / "projects" / "pages-arcana.json",
        seed_admitted_by=example_admitted_by,
    )
    assert s1 == s2
    assert s1["operations_count"] == 25
    assert s1["roles_count"] == 16

    # Exact raw-file SHA-256 verification against custodium.overlay_admission (85b140e1 schema)
    admitted_path = out1 / "ADMITTED-OVERLAY.json"
    manifest = overlay_admission.verify_manifest(admitted_path)
    assert manifest["schema"] == "custodium.admitted-overlay/1"
    for rel, digest in manifest["files"].items():
        assert hashlib.sha256((out1 / rel).read_bytes()).hexdigest() == digest

    real_lstat = os.lstat

    def _lstat_root(path):
        st = real_lstat(path)
        return SimpleNamespace(st_mode=st.st_mode, st_uid=0)

    monkeypatch.setattr(os, "lstat", _lstat_root)
    verified = overlay_admission.verify_overlay(admitted_path, out1)
    assert set(verified) == set(overlay_admission.REQUIRED_FILES)

    # Policy admission passes cleanly
    pol_sha, _ = policy_admission.verify(
        out1 / "policy" / "prod-policy.json",
        out1 / "policy" / "POLICY-ADMISSION.json",
    )
    assert pol_sha == s1["policy_file_sha256"]

    # Byte-exact parity with deploy/examples/
    assert (out1 / "policy" / "prod-policy.json").read_bytes() == (EXAMPLES / "policy" / "prod-policy.json").read_bytes()
    assert (out1 / "secrets-map.json").read_bytes() == (EXAMPLES / "secrets-map.json").read_bytes()
    assert (out1 / "seed" / "projects" / "collective-mailbox.json").read_bytes() == (
        EXAMPLES / "seed" / "projects" / "collective-mailbox.json"
    ).read_bytes()
    assert (out1 / "seed" / "SEED-MANIFEST.json").read_bytes() == (EXAMPLES / "seed" / "SEED-MANIFEST.json").read_bytes()

    # Load all 25 operations into custodium.Catalog and assert v0.4.0 / #13901 contracts
    cat = Catalog(tmp_path / "cat.db")
    res = seed_admission.apply(cat, out1 / "seed")
    assert res["status"] == "applied"
    ops = {op["operation_id"]: op for op in cat.operations(["collective-mailbox"])}
    assert len(ops) == 25

    assert ops["mail.mailbox.wait_for_messages"]["exec"]["adapter"]["config"]["timeout_s"] == 60
    for oid in ("mail.mailbox.send_message", "mail.mailbox.create_task"):
        assert ops[oid]["exec"]["idempotency"] == "target_key"
        assert ops[oid]["exec"]["adapter"]["config"]["forward_idempotency_key"] is True
    assert "in_reply_to" in ops["mail.mailbox.create_task"]["exec"]["adapter"]["config"]["body_fields"]
    assert "thread_id" in ops["mail.mailbox.get_thread"]["exec"]["output_schema"]["required"]

    for oid in (
        "mail.mailbox.peek_new",
        "mail.mailbox.read_new",
        "mail.mailbox.get_history",
        "mail.mailbox.get_thread",
        "mail.mailbox.get_message",
        "mail.mailbox.search",
        "mail.mailbox.list_sent",
        "mail.mailbox.peek_direct",
        "mail.mailbox.send_message",
        "mail.mailbox.create_task",
    ):
        schema_txt = json.dumps(ops[oid]["exec"]["output_schema"])
        assert '"in_reply_to"' in schema_txt and '"metadata"' in schema_txt, oid


def test_omitting_oauth_pairs_fails_closed(tmp_path):
    """DEVIL #14065 B4: omitting --oauth-pairs MUST fail closed without writing any default file."""
    gen = _load_generator()
    out_api = tmp_path / "out_api"
    with pytest.raises(ValueError, match="--oauth-pairs"):
        gen.generate_overlay(EXAMPLES / "mailbox-roster.example.json", out_api)
    assert not (out_api / "oauth_pairs.json").exists()

    out_cli = tmp_path / "out_cli"
    with pytest.raises(SystemExit) as excinfo:
        gen.main(["--roster", str(EXAMPLES / "mailbox-roster.example.json"), "--out-dir", str(out_cli)])
    assert excinfo.value.code != 0
    assert not (out_cli / "oauth_pairs.json").exists()


def test_oauth_pairs_preserved_byte_exact_and_example_opt_in(tmp_path):
    """DEVIL #14065 B4: --oauth-pairs preserves schema/audience/jwks_url/pairs byte-for-byte."""
    gen = _load_generator()
    src_bytes = (EXAMPLES / "oauth_pairs.json").read_bytes()
    src_obj = json.loads(src_bytes.decode("utf-8"))

    out = tmp_path / "preserved"
    summary = gen.generate_overlay(
        EXAMPLES / "mailbox-roster.example.json",
        out,
        oauth_pairs_path=EXAMPLES / "oauth_pairs.json",
    )
    dst_bytes = (out / "oauth_pairs.json").read_bytes()
    assert dst_bytes == src_bytes
    assert summary["oauth_pairs_sha256"] == hashlib.sha256(src_bytes).hexdigest()
    assert summary["oauth_pairs_count"] == len(src_obj["pairs"])

    dst_obj = json.loads(dst_bytes.decode("utf-8"))
    assert dst_obj["schema"] == "custodium-oauth-pairs/1"
    assert dst_obj["audience"] == "https://custodium.arcanada.ai/mcp"
    assert dst_obj["jwks_url"] == "https://auth.arcanada.ai/.well-known/jwks.json"
    assert "realm" not in dst_obj
    assert dst_obj["pairs"] == src_obj["pairs"]

    # Explicit --allow-example-oauth-pairs opt-in also produces byte-exact example oauth_pairs.json
    out_opt = tmp_path / "opt_in"
    assert (
        gen.main(
            [
                "--roster",
                str(EXAMPLES / "mailbox-roster.example.json"),
                "--out-dir",
                str(out_opt),
                "--allow-example-oauth-pairs",
            ]
        )
        == 0
    )
    assert (out_opt / "oauth_pairs.json").read_bytes() == src_bytes


def test_validate_oauth_pairs_preservation_rejects_drift():
    """DEVIL #14065 B4: validate_oauth_pairs_preservation catches dropped pairs and field drift."""
    gen = _load_generator()
    base = json.loads((EXAMPLES / "oauth_pairs.json").read_text(encoding="utf-8"))
    gen.validate_oauth_pairs_preservation(base, json.loads(json.dumps(base)))

    # Dropped pair
    dropped = json.loads(json.dumps(base))
    dropped["pairs"] = dropped["pairs"][:-1]
    with pytest.raises(ValueError, match="dropped pairs"):
        gen.validate_oauth_pairs_preservation(base, dropped)

    # Altered audience
    bad_aud = json.loads(json.dumps(base))
    bad_aud["audience"] = "https://custodium.arcanada.ai"
    with pytest.raises(ValueError, match="audience"):
        gen.validate_oauth_pairs_preservation(base, bad_aud)

    # Altered jwks_url
    bad_jwks = json.loads(json.dumps(base))
    bad_jwks["jwks_url"] = "https://auth.arcanada.ai/oidc/jwks"
    with pytest.raises(ValueError, match="jwks_url"):
        gen.validate_oauth_pairs_preservation(base, bad_jwks)

    # Altered schema
    bad_schema = json.loads(json.dumps(base))
    bad_schema["schema"] = "custodium.oauth-pairs/1"
    with pytest.raises(ValueError, match="schema"):
        gen.validate_oauth_pairs_preservation(base, bad_schema)

    # Injected realm key
    extra_key = json.loads(json.dumps(base))
    extra_key["realm"] = "custodium"
    with pytest.raises(ValueError, match="keys drifted"):
        gen.validate_oauth_pairs_preservation(base, extra_key)


def test_seed_admitted_by_default_and_override(tmp_path):
    """DEVIL #14065 N3: default admitted_by is pending-devil-co-ack-re-14065 and CLI flag overrides it."""
    gen = _load_generator()
    out_default = tmp_path / "default_admitted"
    gen.generate_overlay(
        EXAMPLES / "mailbox-roster.example.json",
        out_default,
        oauth_pairs_path=EXAMPLES / "oauth_pairs.json",
    )
    m_default = json.loads((out_default / "seed" / "SEED-MANIFEST.json").read_text(encoding="utf-8"))
    mbx_default = [e for e in m_default["entries"] if e["path"] == "projects/collective-mailbox.json"][0]
    assert mbx_default["admitted_by"] == "pending-devil-co-ack-re-14065"
    assert "addendum 22:25Z" not in mbx_default["admitted_by"]

    out_override = tmp_path / "override_admitted"
    assert (
        gen.main(
            [
                "--roster",
                str(EXAMPLES / "mailbox-roster.example.json"),
                "--out-dir",
                str(out_override),
                "--oauth-pairs",
                str(EXAMPLES / "oauth_pairs.json"),
                "--seed-admitted-by",
                "DEVIL-Arcana co-ACK re #14065",
            ]
        )
        == 0
    )
    m_override = json.loads((out_override / "seed" / "SEED-MANIFEST.json").read_text(encoding="utf-8"))
    mbx_override = [e for e in m_override["entries"] if e["path"] == "projects/collective-mailbox.json"][0]
    assert mbx_override["admitted_by"] == "DEVIL-Arcana co-ACK re #14065"


def test_unbumped_changed_seed_op_fails_closed(tmp_path):
    from deploy.generate_mailbox_overlay import generate_overlay, validate_seed_version_bumps

    prev = {
        "operations": [
            {"operation_id": "mail.mailbox.whoami", "version": "4", "exec": {"url": "https://old.example"}},
        ]
    }
    cur = {
        "operations": [
            {"operation_id": "mail.mailbox.whoami", "version": "4", "exec": {"url": "https://new.example"}},
        ]
    }
    with pytest.raises(ValueError, match="unbumped changed seed operation"):
        validate_seed_version_bumps(prev, cur)

    # Also verify generate_overlay refuses to write when --previous-seed matches version with altered contract
    prev_path = tmp_path / "prev-seed.json"
    prev_path.write_text(json.dumps(prev), encoding="utf-8")
    out_dir = tmp_path / "out"
    with pytest.raises(ValueError, match="mail.mailbox.whoami"):
        generate_overlay(
            Path("deploy/examples/mailbox-roster.example.json"),
            out_dir,
            allow_example_oauth_pairs=True,
            previous_seed_path=prev_path,
        )
    assert not (out_dir / "seed" / "projects" / "collective-mailbox.json").exists()


def test_v5_seed_upgrades_cleanly_in_existing_catalog_db(tmp_path):
    """Simulate immutable prod catalog.db containing pre-v5 op versions, then admit v5 25-op seed."""
    from custodium.catalog import Catalog
    from custodium.bootstrap import load_tree
    from deploy.generate_mailbox_overlay import generate_overlay

    out_dir = tmp_path / "v5"
    generate_overlay(
        Path("deploy/examples/mailbox-roster.example.json"),
        out_dir,
        allow_example_oauth_pairs=True,
    )
    v5_card = json.loads((out_dir / "seed" / "projects" / "collective-mailbox.json").read_text(encoding="utf-8"))
    by_id = {op["operation_id"]: op for op in v5_card["operations"]}
    assert by_id["mail.mailbox.whoami"]["version"] == "4"
    for oid in (
        "mail.mailbox.claim_task",
        "mail.mailbox.complete_task",
        "mail.mailbox.list_agents",
        "mail.mailbox.list_channels",
        "mail.mailbox.list_tasks",
    ):
        assert by_id[oid]["version"] == "3"

    # Populate scratch catalog with pre-v5 versions (whoami v3 + 5 ops v2) with older contracts,
    # then load full v5 seed tree and verify 0 immutable-contract errors.
    cat = Catalog(tmp_path / "catalog.db")
    old_ops = []
    for op in v5_card["operations"][:12]:
        copy_op = json.loads(json.dumps(op))
        if copy_op["operation_id"] == "mail.mailbox.whoami":
            copy_op["version"] = "3"
            copy_op["doc"]["title"] = "Legacy v3 title"
        elif copy_op["operation_id"] in {
            "mail.mailbox.claim_task",
            "mail.mailbox.complete_task",
            "mail.mailbox.list_agents",
            "mail.mailbox.list_channels",
            "mail.mailbox.list_tasks",
        }:
            copy_op["version"] = "2"
            copy_op["doc"]["title"] = "Legacy v2 title"
        old_ops.append(copy_op)
    old_card = dict(v5_card, operations=old_ops)
    old_dir = tmp_path / "old_seed"
    (old_dir / "projects").mkdir(parents=True)
    (old_dir / "projects" / "collective-mailbox.json").write_text(json.dumps(old_card), encoding="utf-8")
    load_tree(cat, old_dir)
    # Now admit v5 25-op seed onto the SAME immutable catalog.db!
    load_tree(cat, out_dir / "seed")
    assert len(list(cat.operations(["collective-mailbox"]))) == 25
