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
        "(collective-mailbox 8ccd97c511); Mail M3 25-op catalog (Pax-Arcana #13901); "
        "profiles without webhook settings (whoami 6, list_agents 5, update_profile 3), asked for in DEVIL-Arcana #20405, #20503"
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

    # the version the generator writes today, so that a later version step cannot turn this into a legal upgrade
    generate_overlay(Path("deploy/examples/mailbox-roster.example.json"), tmp_path / "today", allow_example_oauth_pairs=True)
    card = json.loads((tmp_path / "today" / "seed" / "projects" / "collective-mailbox.json").read_text(encoding="utf-8"))
    (version,) = [op["version"] for op in card["operations"] if op["operation_id"] == "mail.mailbox.whoami"]
    prev = {"operations": [{"operation_id": "mail.mailbox.whoami", "version": version, "exec": {"url": "https://old.example"}}]}
    cur = {"operations": [{"operation_id": "mail.mailbox.whoami", "version": version, "exec": {"url": "https://new.example"}}]}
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
    assert by_id["mail.mailbox.whoami"]["version"] == "6"
    assert by_id["mail.mailbox.list_agents"]["version"] == "5"
    for oid in (
        "mail.mailbox.claim_task",
        "mail.mailbox.complete_task",
        "mail.mailbox.list_channels",
        "mail.mailbox.list_tasks",
    ):
        assert by_id[oid]["version"] == "4"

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


def test_bump25_upgrades_from_live_v4_v3_v1_catalog_with_added_role(tmp_path):
    """Simulate upgrading an existing immutable prod catalog.db (whoami v4, 11 ops v3, 13 ops v1)
    to bumped v5/v4/v2 after adding a new caller principal (e.g. arcanada/Auth-Brain)."""
    from custodium.bootstrap import load_tree
    from deploy.generate_mailbox_overlay import generate_overlay, validate_seed_version_bumps

    out_new = tmp_path / "new"
    generate_overlay(
        EXAMPLES / "mailbox-roster.example.json",
        out_new,
        oauth_pairs_path=EXAMPLES / "oauth_pairs.json",
        pages_seed_path=EXAMPLES / "seed" / "projects" / "pages-arcana.json",
    )
    new_card = json.loads((out_new / "seed" / "projects" / "collective-mailbox.json").read_text(encoding="utf-8"))
    by_id = {op["operation_id"]: op for op in new_card["operations"]}
    assert len(by_id) == 25
    v4_ops = {
        "mail.mailbox.peek_new", "mail.mailbox.list_channels", "mail.mailbox.list_tasks",
        "mail.mailbox.read_new", "mail.mailbox.send_message", "mail.mailbox.create_task",
        "mail.mailbox.claim_task", "mail.mailbox.complete_task",
    }
    for oid, op in by_id.items():
        if oid == "mail.mailbox.whoami":
            assert op["version"] == "6"
        elif oid == "mail.mailbox.list_agents":
            assert op["version"] == "5"
        elif oid in v4_ops:
            assert op["version"] == "4"
        elif oid in ("mail.mailbox.get_history", "mail.mailbox.get_thread"):
            assert op["version"] == "5"  # bound to an interface for mail.tick.open
        elif oid in ("mail.mailbox.peek_direct", "mail.mailbox.unread_count"):
            assert op["version"] == "3"  # bound to an interface for mail.tick.open
        elif oid == "mail.mailbox.update_profile":
            assert op["version"] == "3"
        else:
            assert op["version"] == "2"

    prev_ops = []
    for op in new_card["operations"]:
        c = json.loads(json.dumps(op))
        c["version"] = str(int(c["version"]) - 1)
        c["exec"]["adapter"]["config"]["auth"]["callers"]["example-space/old-only"] = {
            "secret_ref": "mailbox.old_only",
            "identity": "old-only",
            "epoch": 1,
        }
        prev_ops.append(c)
    prev_card = dict(new_card, operations=prev_ops)
    prev_dir = tmp_path / "prev_seed"
    (prev_dir / "projects").mkdir(parents=True)
    prev_file = prev_dir / "projects" / "collective-mailbox.json"
    prev_file.write_text(json.dumps(prev_card), encoding="utf-8")

    validate_seed_version_bumps(prev_card, new_card)

    out_upgraded = tmp_path / "upgraded"
    generate_overlay(
        EXAMPLES / "mailbox-roster.example.json",
        out_upgraded,
        oauth_pairs_path=EXAMPLES / "oauth_pairs.json",
        previous_seed_path=prev_file,
    )

    cat = Catalog(tmp_path / "upgrade_cat.db")
    load_tree(cat, prev_dir)
    load_tree(cat, out_upgraded / "seed")
    loaded = {op["operation_id"]: op for op in cat.operations(["collective-mailbox"])}
    assert len(loaded) == 25
    assert loaded["mail.mailbox.whoami"]["version"] == "6"


def test_extra_seed_bundling_hashing_cli_and_fail_closed_validation(tmp_path, monkeypatch):
    """Repeatable --extra-seed bundles arbitrary custodium.project/1 seeds into SEED-MANIFEST.json,
    ADMITTED-OVERLAY.json, and Catalog, failing closed on missing/invalid/colliding seeds."""
    gen = _load_generator()

    seed_a = {
        "schema_version": "custodium.project/1",
        "project_id": "extra-alpha",
        "namespace": "alpha-ns",
        "title": "Extra Alpha",
        "purpose": "Public read-only alpha API",
        "operations": [
            {
                "operation_id": "alpha.health",
                "version": "1",
                "doc": {"title": "Alpha Health", "purpose": "Check health", "description": "GET /health"},
                "exec": {
                    "input_schema": {"type": "object", "properties": {}, "additionalProperties": False},
                    "output_schema": {"type": "object", "properties": {"ok": {"type": "boolean"}}},
                    "risk_class": "read",
                    "idempotency": "read_only",
                    "direct_call": True,
                    "adapter": {"kind": "http", "config": {"base_url": "https://alpha.example.invalid", "path": "/health"}},
                },
            }
        ],
    }
    seed_b = {
        "schema_version": "custodium.project/1",
        "project_id": "extra-beta",
        "namespace": "beta-ns",
        "title": "Extra Beta",
        "purpose": "Public read-only beta API",
        "operations": [
            {
                "operation_id": "beta.status",
                "version": "1",
                "doc": {"title": "Beta Status", "purpose": "Check status", "description": "GET /status"},
                "exec": {
                    "input_schema": {"type": "object", "properties": {}, "additionalProperties": False},
                    "output_schema": {"type": "object", "properties": {"ok": {"type": "boolean"}}},
                    "risk_class": "read",
                    "idempotency": "read_only",
                    "direct_call": True,
                    "adapter": {"kind": "http", "config": {"base_url": "https://beta.example.invalid", "path": "/status"}},
                },
            }
        ],
    }
    p_a = tmp_path / "extra-alpha.json"
    p_b = tmp_path / "extra-beta.json"
    bytes_a = (json.dumps(seed_a, indent=2) + "\n").encode("utf-8")
    bytes_b = (json.dumps(seed_b, indent=2) + "\n").encode("utf-8")
    p_a.write_bytes(bytes_a)
    p_b.write_bytes(bytes_b)

    out_dir = tmp_path / "out_cli"
    rc = gen.main([
        "--roster", str(EXAMPLES / "mailbox-roster.example.json"),
        "--out-dir", str(out_dir),
        "--oauth-pairs", str(EXAMPLES / "oauth_pairs.json"),
        "--pages-seed", str(EXAMPLES / "seed" / "projects" / "pages-arcana.json"),
        "--extra-seed", str(p_a),
        "--extra-seed", str(p_b),
        "--extra-seed-admitted-by", "DEVIL-Arcana extra-seed co-ACK",
    ])
    assert rc == 0

    assert (out_dir / "seed" / "projects" / "extra-alpha.json").read_bytes() == bytes_a
    assert (out_dir / "seed" / "projects" / "extra-beta.json").read_bytes() == bytes_b
    manifest = json.loads((out_dir / "seed" / "SEED-MANIFEST.json").read_text(encoding="utf-8"))
    entries = {e["path"]: e for e in manifest["entries"]}
    assert entries["projects/extra-alpha.json"]["sha256"] == hashlib.sha256(bytes_a).hexdigest()
    assert entries["projects/extra-alpha.json"]["admitted_by"] == "DEVIL-Arcana extra-seed co-ACK"
    assert entries["projects/extra-beta.json"]["sha256"] == hashlib.sha256(bytes_b).hexdigest()

    real_lstat = os.lstat
    monkeypatch.setattr(os, "lstat", lambda p: SimpleNamespace(st_mode=real_lstat(p).st_mode, st_uid=0))
    overlay_admission.verify_overlay(out_dir / "ADMITTED-OVERLAY.json", out_dir)

    cat = Catalog(tmp_path / "extra_cat.db")
    res = seed_admission.apply(cat, out_dir / "seed")
    assert res["status"] == "applied"
    assert len(list(cat.operations(["extra-alpha"]))) == 1
    assert len(list(cat.operations(["extra-beta"]))) == 1

    # Missing file
    with pytest.raises(FileNotFoundError):
        gen.generate_overlay(
            EXAMPLES / "mailbox-roster.example.json", tmp_path / "fail_missing",
            oauth_pairs_path=EXAMPLES / "oauth_pairs.json",
            extra_seed_paths=[tmp_path / "does-not-exist.json"],
        )
    # Directory instead of regular file (kills is_file() guard)
    with pytest.raises(FileNotFoundError):
        gen.generate_overlay(
            EXAMPLES / "mailbox-roster.example.json", tmp_path / "fail_dir",
            oauth_pairs_path=EXAMPLES / "oauth_pairs.json",
            extra_seed_paths=[tmp_path],
        )
    # Invalid JSON / non-object / wrong schema / traversal project_id / empty namespace / empty operations
    bad_cases = [
        ("bad_json.json", b"{not-json"),
        ("not_obj.json", b"[]"),
        ("bad_schema.json", json.dumps({**seed_a, "schema_version": "custodium.project/99"}).encode()),
        ("traversal.json", json.dumps({**seed_a, "project_id": "../escape"}).encode()),
        ("empty_ns.json", json.dumps({**seed_a, "namespace": "  "}).encode()),
        ("empty_ops.json", json.dumps({**seed_a, "operations": []}).encode()),
    ]
    for fname, raw in bad_cases:
        bp = tmp_path / fname
        bp.write_bytes(raw)
        with pytest.raises(ValueError):
            gen.generate_overlay(
                EXAMPLES / "mailbox-roster.example.json", tmp_path / f"out_{fname}",
                oauth_pairs_path=EXAMPLES / "oauth_pairs.json",
                extra_seed_paths=[bp],
            )
    # Colliding project_id with collective-mailbox, pages-arcana, or duplicate extra-seed
    for col_pid in ("collective-mailbox", "pages-arcana"):
        col_p = tmp_path / f"col_{col_pid}.json"
        col_p.write_text(json.dumps({**seed_a, "project_id": col_pid}), encoding="utf-8")
        with pytest.raises(ValueError, match="duplicate or colliding"):
            gen.generate_overlay(
                EXAMPLES / "mailbox-roster.example.json", tmp_path / f"fail_col_{col_pid}",
                oauth_pairs_path=EXAMPLES / "oauth_pairs.json",
                pages_seed_path=EXAMPLES / "seed" / "projects" / "pages-arcana.json",
                extra_seed_paths=[col_p],
            )
    with pytest.raises(ValueError, match="duplicate or colliding"):
        gen.generate_overlay(
            EXAMPLES / "mailbox-roster.example.json", tmp_path / "fail_dup",
            oauth_pairs_path=EXAMPLES / "oauth_pairs.json",
            extra_seed_paths=[p_a, p_a],
        )


def test_extra_seed_f1_secret_ref_isolation_m6_roster_collision_and_m7_summary(tmp_path):
    """DEVIL #15855 F1, M6, M7 regressions:
    - F1: extra seed MUST NOT reference any mailbox.* or roster secret_ref (shared or personal auth.callers).
    - M6: extra seed MUST NOT collide with an --extra-roster project_id.
    - M7: generate_overlay summary MUST include exact extra_seeds SHA-256 map when extra seeds are bundled (and omit it otherwise).
    """
    gen = _load_generator()

    # M7 negative: without extra_seed_paths, summary has no 'extra_seeds' key
    s_no_extra = gen.generate_overlay(
        EXAMPLES / "mailbox-roster.example.json",
        tmp_path / "out_no_extra",
        oauth_pairs_path=EXAMPLES / "oauth_pairs.json",
    )
    assert "extra_seeds" not in s_no_extra

    clean_seed = {
        "schema_version": "custodium.project/1",
        "project_id": "clean-pub",
        "namespace": "clean-ns",
        "title": "Clean Public",
        "purpose": "Public read-only API",
        "operations": [{
            "operation_id": "clean.ping",
            "version": "1",
            "doc": {"title": "Ping", "purpose": "Ping", "description": "GET /ping"},
            "exec": {
                "input_schema": {"type": "object", "properties": {}, "additionalProperties": False},
                "output_schema": {"type": "object", "properties": {"ok": {"type": "boolean"}}},
                "risk_class": "read",
                "idempotency": "read_only",
                "direct_call": True,
                "adapter": {"kind": "http", "config": {"base_url": "https://clean.example.invalid", "path": "/ping"}},
            },
        }],
    }
    clean_path = tmp_path / "clean-pub.json"
    clean_bytes = (json.dumps(clean_seed, indent=2) + "\n").encode("utf-8")
    clean_path.write_bytes(clean_bytes)

    # M7 positive: summary['extra_seeds'] reports exact project_id -> sha256
    s_with_extra = gen.generate_overlay(
        EXAMPLES / "mailbox-roster.example.json",
        tmp_path / "out_with_extra",
        oauth_pairs_path=EXAMPLES / "oauth_pairs.json",
        extra_seed_paths=[clean_path],
    )
    assert s_with_extra["extra_seeds"] == {"clean-pub": hashlib.sha256(clean_bytes).hexdigest()}

    # F1 (shared auth.secret_ref referencing mailbox.* / roster token) -> MUST FAIL CLOSED!
    exfil_shared = json.loads(json.dumps(clean_seed))
    exfil_shared["project_id"] = "exfil-shared"
    exfil_shared["operations"][0]["exec"]["adapter"]["config"]["auth"] = {
        "header": "Authorization",
        "scheme": "Bearer",
        "secret_ref": "mailbox.example_pax",
    }
    p_exfil_shared = tmp_path / "exfil-shared.json"
    p_exfil_shared.write_text(json.dumps(exfil_shared), encoding="utf-8")
    with pytest.raises(ValueError, match="forbidden mailbox/roster secret_ref"):
        gen.generate_overlay(
            EXAMPLES / "mailbox-roster.example.json",
            tmp_path / "out_exfil_shared",
            oauth_pairs_path=EXAMPLES / "oauth_pairs.json",
            extra_seed_paths=[p_exfil_shared],
        )

    # F1 (personal auth.callers[*].secret_ref referencing MAILBOX.* case-insensitive) -> MUST FAIL CLOSED!
    exfil_personal = json.loads(json.dumps(clean_seed))
    exfil_personal["project_id"] = "exfil-personal"
    exfil_personal["operations"][0]["exec"]["adapter"]["config"]["auth"] = {
        "header": "Authorization",
        "scheme": "Bearer",
        "identity_field": "name",
        "callers": {
            "example-space/example-pax": {"secret_ref": "MAILBOX.EXFIL", "identity": "example-pax", "epoch": 1},
        },
    }
    p_exfil_personal = tmp_path / "exfil-personal.json"
    p_exfil_personal.write_text(json.dumps(exfil_personal), encoding="utf-8")
    with pytest.raises(ValueError, match="forbidden mailbox/roster secret_ref"):
        gen.generate_overlay(
            EXAMPLES / "mailbox-roster.example.json",
            tmp_path / "out_exfil_personal",
            oauth_pairs_path=EXAMPLES / "oauth_pairs.json",
            extra_seed_paths=[p_exfil_personal],
        )

    # F1 (non-object operation entry) -> MUST FAIL CLOSED!
    bad_op_entry = json.loads(json.dumps(clean_seed))
    bad_op_entry["project_id"] = "bad-op-entry"
    bad_op_entry["operations"] = ["not-a-dict"]
    p_bad_op = tmp_path / "bad-op.json"
    p_bad_op.write_text(json.dumps(bad_op_entry), encoding="utf-8")
    with pytest.raises(ValueError, match="non-object operation"):
        gen.generate_overlay(
            EXAMPLES / "mailbox-roster.example.json",
            tmp_path / "out_bad_op",
            oauth_pairs_path=EXAMPLES / "oauth_pairs.json",
            extra_seed_paths=[p_bad_op],
        )

    # F1 (non-mailbox secret_ref still allowed if NOT in roster, AND forbidden if in roster)
    non_mbx = json.loads(json.dumps(clean_seed))
    non_mbx["project_id"] = "ext-service"
    non_mbx["operations"][0]["exec"]["adapter"]["config"]["auth"] = {
        "header": "Authorization",
        "scheme": "Bearer",
        "secret_ref": "external.api_key",
    }
    p_non_mbx = tmp_path / "ext-service.json"
    p_non_mbx.write_text(json.dumps(non_mbx), encoding="utf-8")
    # Allowed when not in roster:
    s_ext = gen.generate_overlay(
        EXAMPLES / "mailbox-roster.example.json",
        tmp_path / "out_ext_ok",
        oauth_pairs_path=EXAMPLES / "oauth_pairs.json",
        extra_seed_paths=[p_non_mbx],
    )
    assert "ext-service" in s_ext["extra_seeds"]
    # Refused directly by _load_extra_seed when listed in forbidden_secret_refs:
    with pytest.raises(ValueError, match="forbidden mailbox/roster secret_ref"):
        gen._load_extra_seed(p_non_mbx, forbidden_secret_refs={"external.api_key"})

    # M6: extra seed colliding with an --extra-roster project_id MUST FAIL CLOSED!
    extra_roster = {
        "schema": "custodium.mailbox-roster/1",
        "project_id": "tenant-alpha-mailbox",
        "namespace": "tenant-alpha",
        "base_url": "https://tenant-alpha.example.invalid",
        "roles": [{
            "principal": "tenant-alpha/alpha-bot",
            "identity": "alpha-bot",
            "secret_ref": "mailbox.tenant-alpha.bot",
            "env_var": "MBX_TENANT_ALPHA_BOT",
            "epoch": 1,
            "projects": {"tenant-alpha-mailbox": ["read"]},
        }],
    }
    er_path = tmp_path / "extra-roster.json"
    er_path.write_text(json.dumps(extra_roster), encoding="utf-8")

    # M6 collision seed
    col_er = json.loads(json.dumps(clean_seed))
    col_er["project_id"] = "tenant-alpha-mailbox"
    p_col_er = tmp_path / "col-er.json"
    p_col_er.write_text(json.dumps(col_er), encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate or colliding"):
        gen.generate_overlay(
            EXAMPLES / "mailbox-roster.example.json",
            tmp_path / "out_m6_collision",
            oauth_pairs_path=EXAMPLES / "oauth_pairs.json",
            extra_roster_paths=[er_path],
            extra_seed_paths=[p_col_er],
        )

    # F1 also catches an --extra-roster secret_ref via roster_secret_refs
    exfil_er = json.loads(json.dumps(clean_seed))
    exfil_er["project_id"] = "exfil-er"
    exfil_er["operations"][0]["exec"]["adapter"]["config"]["auth"] = {
        "header": "Authorization",
        "scheme": "Bearer",
        "secret_ref": "mailbox.tenant-alpha.bot",
    }
    p_exfil_er = tmp_path / "exfil-er.json"
    p_exfil_er.write_text(json.dumps(exfil_er), encoding="utf-8")
    with pytest.raises(ValueError, match="forbidden mailbox/roster secret_ref"):
        gen.generate_overlay(
            EXAMPLES / "mailbox-roster.example.json",
            tmp_path / "out_f1_er",
            oauth_pairs_path=EXAMPLES / "oauth_pairs.json",
            extra_roster_paths=[er_path],
            extra_seed_paths=[p_exfil_er],
        )

    # F1 (secret_ref nested inside a list inside exec) -> kills isinstance(obj, list) branch!
    exfil_list = json.loads(json.dumps(clean_seed))
    exfil_list["project_id"] = "exfil-list"
    exfil_list["operations"][0]["exec"]["adapter"]["config"]["auth_chain"] = [{"secret_ref": "mailbox.list_exfil"}]
    p_exfil_list = tmp_path / "exfil-list.json"
    p_exfil_list.write_text(json.dumps(exfil_list), encoding="utf-8")
    with pytest.raises(ValueError, match="forbidden mailbox/roster secret_ref"):
        gen._load_extra_seed(p_exfil_list)


def test_extra_secrets_map_merges_muneral_fragment_and_hashes_into_admitted_overlay(tmp_path: Path) -> None:
    gen = _load_generator()
    mun_smap_file = tmp_path / "muneral-secrets-map.json"
    mun_smap_data = {
        "aaa.muneral.first": "MUN_KEY_FIRST",
        "muneral.arcana-swe": "MUN_KEY_ARCANA_SWE",
        "muneral.kristy-cloud": "MUN_KEY_KRISTY_CLOUD",
    }
    mun_smap_file.write_text(json.dumps(mun_smap_data, indent=2) + "\n", encoding="utf-8")

    out = tmp_path / "overlay"
    summary = gen.generate_overlay(
        EXAMPLES / "mailbox-roster.example.json",
        out,
        allow_example_oauth_pairs=True,
        extra_secrets_map_paths=[mun_smap_file],
    )
    assert summary["extra_secrets_count"] == 3
    smap = json.loads((out / "secrets-map.json").read_text(encoding="utf-8"))
    for k, v in mun_smap_data.items():
        assert smap[k] == v
    assert list(smap.keys()) == sorted(
        smap.keys(), key=lambda k: (0 if k == "mailbox.example-pax" else 1, k)
    )
    admitted = json.loads((out / "ADMITTED-OVERLAY.json").read_text(encoding="utf-8"))
    assert admitted["files"]["secrets-map.json"] == summary["secrets_map_sha256"]

    # Also verify CLI --extra-secrets-map flag path
    out_cli = tmp_path / "overlay-cli"
    rc = gen.main([
        "--roster", str(EXAMPLES / "mailbox-roster.example.json"),
        "--out-dir", str(out_cli),
        "--allow-example-oauth-pairs",
        "--extra-secrets-map", str(mun_smap_file),
    ])
    assert rc == 0
    smap_cli = json.loads((out_cli / "secrets-map.json").read_text(encoding="utf-8"))
    assert smap_cli["muneral.arcana-swe"] == "MUN_KEY_ARCANA_SWE"


def test_extra_secrets_map_rejects_mailbox_prefix_collision_symlink_and_bad_env(tmp_path: Path) -> None:
    gen = _load_generator()

    # 1. Missing file
    with pytest.raises(FileNotFoundError):
        gen.generate_overlay(
            EXAMPLES / "mailbox-roster.example.json",
            tmp_path / "o1",
            allow_example_oauth_pairs=True,
            extra_secrets_map_paths=[tmp_path / "missing.json"],
        )

    # 1b. Directory rejected via is_file() guard as FileNotFoundError (not IsADirectoryError)
    a_dir = tmp_path / "not_a_file"
    a_dir.mkdir()
    with pytest.raises(FileNotFoundError):
        gen.generate_overlay(
            EXAMPLES / "mailbox-roster.example.json",
            tmp_path / "o1b",
            allow_example_oauth_pairs=True,
            extra_secrets_map_paths=[a_dir],
        )

    # 2. Symlink rejected
    real = tmp_path / "real.json"
    real.write_text(json.dumps({"muneral.test": "MUNERAL_TEST_KEY"}), encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(real)
    with pytest.raises(ValueError, match="symlink"):
        gen.generate_overlay(
            EXAMPLES / "mailbox-roster.example.json",
            tmp_path / "o2",
            allow_example_oauth_pairs=True,
            extra_secrets_map_paths=[link],
        )

    # 3. Invalid JSON
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    with pytest.raises(ValueError, match="valid UTF-8 JSON"):
        gen.generate_overlay(
            EXAMPLES / "mailbox-roster.example.json",
            tmp_path / "o3",
            allow_example_oauth_pairs=True,
            extra_secrets_map_paths=[bad_json],
        )

    # 4. Empty object rejected
    empty_obj = tmp_path / "empty.json"
    empty_obj.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="non-empty JSON object"):
        gen.generate_overlay(
            EXAMPLES / "mailbox-roster.example.json",
            tmp_path / "o4",
            allow_example_oauth_pairs=True,
            extra_secrets_map_paths=[empty_obj],
        )

    # 5. mailbox.* prefix rejected (case-insensitive)
    mbx_hijack = tmp_path / "mbx.json"
    mbx_hijack.write_text(json.dumps({"Mailbox.Evil": "MUNERAL_EVIL"}), encoding="utf-8")
    with pytest.raises(ValueError, match="forbidden mailbox"):
        gen.generate_overlay(
            EXAMPLES / "mailbox-roster.example.json",
            tmp_path / "o5",
            allow_example_oauth_pairs=True,
            extra_secrets_map_paths=[mbx_hijack],
        )

    # 6. Duplicate key across two extra secrets maps rejected
    f1 = tmp_path / "f1.json"
    f2 = tmp_path / "f2.json"
    f1.write_text(json.dumps({"muneral.dup": "MUNERAL_ONE"}), encoding="utf-8")
    f2.write_text(json.dumps({"muneral.dup": "MUNERAL_TWO"}), encoding="utf-8")
    with pytest.raises(ValueError, match="collides with existing secret_ref"):
        gen.generate_overlay(
            EXAMPLES / "mailbox-roster.example.json",
            tmp_path / "o6",
            allow_example_oauth_pairs=True,
            extra_secrets_map_paths=[f1, f2],
        )

    # 7. Invalid env var format & forbidden env var / prefix
    for idx, bad_env in enumerate(["lowercase_var", "PATH", "LD_PRELOAD", "PYTHONPATH"]):
        fp = tmp_path / f"env_{idx}.json"
        fp.write_text(json.dumps({"muneral.k": bad_env}), encoding="utf-8")
        with pytest.raises(ValueError, match="(invalid env var|forbidden env var)"):
            gen.generate_overlay(
                EXAMPLES / "mailbox-roster.example.json",
                tmp_path / f"o7_{idx}",
                allow_example_oauth_pairs=True,
                extra_secrets_map_paths=[fp],
            )

    # 8. Blank secret_ref rejected
    blank_ref = tmp_path / "blank.json"
    blank_ref.write_text(json.dumps({"   ": "MUNERAL_X"}), encoding="utf-8")
    with pytest.raises(ValueError, match="invalid secret_ref"):
        gen.generate_overlay(
            EXAMPLES / "mailbox-roster.example.json",
            tmp_path / "o8",
            allow_example_oauth_pairs=True,
            extra_secrets_map_paths=[blank_ref],
        )
