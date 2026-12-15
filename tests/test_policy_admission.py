"""Condition A5: the committed production policy starts only when admitted by sha256 with both acks."""
import hashlib
import json
from pathlib import Path

import pytest

from custodium import policy_admission as pa
from custodium.ports import Actor, FilePolicy

ROOT = Path(__file__).resolve().parents[1]
PROD = ROOT / "deploy" / "policy" / "prod-policy.json"
GRANTED = ("arcanada/Arcana-SWE", "arcanada/Custodium-Brain", "knowledge-collective/DEVIL-Arcana")


def _write(tmp_path, policy, acked=("DEVIL-Arcana", "Custodium-Brain"), sha=None, **extra):
    policy = {"enforce_capabilities": True, **policy} if isinstance(policy, dict) else policy
    p = tmp_path / "policy.json"
    p.write_text(json.dumps(policy))
    rec = {"sha256": sha or hashlib.sha256(p.read_bytes()).hexdigest(), "announced_in": "test", "acked_by": list(acked)}
    rec.update(extra)
    a = tmp_path / "admission.json"
    a.write_text(json.dumps(rec))
    return p, a


def _actor(principal):
    ns, aid = principal.split("/", 1)
    return Actor(actor_id=aid, namespace=ns)


def test_admitted_policy_passes(tmp_path):
    p, a = _write(tmp_path, {"actors": {"a/b": {"projects": {"x": ["read"]}}}})
    sha, policy = pa.verify(p, a)
    assert sha == hashlib.sha256(p.read_bytes()).hexdigest()
    assert pa.grant_lines(policy) == ["a/b projects=x:read"]


@pytest.mark.parametrize("acked", [(), ("DEVIL-Arcana",), ("Custodium-Brain",), ("devil-arcana", "custodium-brain")])
def test_missing_ack_refused(tmp_path, acked):
    p, a = _write(tmp_path, {"actors": {}}, acked=acked)
    with pytest.raises(pa.PolicyRefused, match="not acknowledged"):
        pa.verify(p, a)


def test_sha_mismatch_refused(tmp_path):
    p, a = _write(tmp_path, {"actors": {}}, sha="0" * 64)
    with pytest.raises(pa.PolicyRefused, match="does not match"):
        pa.verify(p, a)


def test_extra_admission_key_refused(tmp_path):
    p, a = _write(tmp_path, {"actors": {}}, note="x")
    with pytest.raises(pa.PolicyRefused, match="exactly"):
        pa.verify(p, a)


@pytest.mark.parametrize("policy", [
    {"actors": {"*": {"projects": {"x": ["read"]}}}},
    {"actors": {"a/*": {"projects": {"x": ["read"]}}}},
    {"actors": {"nonamespace": {"projects": {"x": ["read"]}}}},
    {"actors": {"a/b": {"projects": {"*": ["read"]}}}},
    {"actors": {"a/b": {"programs": ["*"]}}},
    {"actors": {"a/b": {"projects": {}, "admin": True}}},
    {"actors": {}, "default": "allow"},
    {"actors": []},
    # DEVIL B-2: grant values are type-checked
    {"actors": {"a/b": {"projects": {"x": "read"}}}},
    {"actors": {"a/b": {"projects": {"x": ["root"]}}}},
    {"actors": {"a/b": {"projects": {"x": []}}}},
    {"actors": {"a/b": {"projects": {"x": ["read", "read"]}}}},
    {"actors": {"a/b": {"projects": {"x": [1]}}}},
    {"actors": {"a/b": {"projects": ["x"]}}},
    {"actors": {"a/b": {"visible": "x"}}},
    {"actors": {"a/b": {"programs": [""]}}},
    {"actors": {"a/b": {"capabilities": [None]}}},
    {"actors": {"a/b/c": {"projects": {"x": ["read"]}}}},
    {"actors": {"/b": {"projects": {"x": ["read"]}}}},
])
def test_wildcards_and_unknown_shapes_refused(tmp_path, policy):
    p, a = _write(tmp_path, policy)
    with pytest.raises(pa.PolicyRefused):
        pa.verify(p, a)


@pytest.mark.parametrize("flag", [None, False, "true", 1])
def test_enforce_capabilities_must_stay_true(tmp_path, flag):
    # DEVIL B-1: FilePolicy.load defaults enforce_capabilities to False; a policy may not drop or loosen it.
    policy = {"actors": {}} if flag is None else {"enforce_capabilities": flag, "actors": {}}
    p = tmp_path / "policy.json"
    p.write_text(json.dumps(policy))
    a = tmp_path / "admission.json"
    a.write_text(json.dumps({"sha256": hashlib.sha256(p.read_bytes()).hexdigest(), "announced_in": "t",
                             "acked_by": ["DEVIL-Arcana", "Custodium-Brain"]}))
    with pytest.raises(pa.PolicyRefused, match="enforce_capabilities"):
        pa.verify(p, a)


@pytest.mark.parametrize("sha", ["Z" * 64, "A" * 64, "0" * 63, 7])
def test_admission_sha_must_be_lowercase_hex(tmp_path, sha):
    p, a = _write(tmp_path, {"actors": {}}, sha=sha)
    with pytest.raises(pa.PolicyRefused, match="hex"):
        pa.verify(p, a)


def test_effects_mirror_catalog_risk_order():
    from custodium.catalog import RISK_ORDER
    assert pa.EFFECTS == frozenset(RISK_ORDER)


def test_unreadable_files_refused(tmp_path):
    with pytest.raises(pa.PolicyRefused, match="unreadable"):
        pa.verify(tmp_path / "missing.json", tmp_path / "missing-adm.json")


def test_main_prints_sha_and_grant_diff(tmp_path, capsys):
    p, a = _write(tmp_path, {"actors": {"a/b": {"projects": {"x": ["read"]}}}})
    prev = tmp_path / "prev.json"
    prev.write_text('{"actors": {}}')
    assert pa.main([str(p), str(a), "--diff-against", str(prev)]) == 0
    out = capsys.readouterr().out
    assert "policy admitted sha256=" in out and "grant-diff + a/b projects=x:read" in out


def test_main_refuses_with_rc_1(tmp_path, capsys):
    p, a = _write(tmp_path, {"actors": {}}, acked=())
    assert pa.main([str(p), str(a)]) == 1
    assert "REFUSED" in capsys.readouterr().err


def test_committed_prod_policy_grants_only_pages_read_to_the_explicit_list():
    raw = PROD.read_text()
    assert "*" not in raw and "collective-mailbox" not in raw
    policy = FilePolicy.load(PROD)
    assert policy.enforce_capabilities is True
    assert sorted(policy.actors) == sorted(GRANTED)
    for principal in GRANTED:
        actor = _actor(principal)
        assert policy.allows(actor, "pages-arcana", "read")
        assert not policy.allows(actor, "pages-arcana", "write_reversible")
        assert not policy.allows(actor, "collective-mailbox", "read")
    outsider = _actor("arcanada/Arcana-Brain")
    assert not policy.allows(outsider, "pages-arcana", "read")
    assert policy.visible_projects(outsider) == set()


def test_committed_admission_record_is_well_formed_and_matches_the_policy_sha():
    rec = json.loads((PROD.parent / "POLICY-ADMISSION.json").read_text())
    assert set(rec) == {"sha256", "announced_in", "acked_by"}
    assert rec["sha256"] == hashlib.sha256(PROD.read_bytes()).hexdigest()


# DEVIL N-5: a repeated key would let a later grant silently replace an earlier one, so the admitted bytes
# could mean something other than what the reviewers read.
DUP_POLICY = ('{"enforce_capabilities": true, "actors": {"a/b": {"projects": {"x": ["read"]}},'
              ' "a/b": {"projects": {"x": ["read", "execute"]}}}}')


def _admit_raw(tmp_path, raw):
    p = tmp_path / "policy.json"
    p.write_text(raw)
    a = tmp_path / "admission.json"
    a.write_text(json.dumps({"sha256": hashlib.sha256(p.read_bytes()).hexdigest(), "announced_in": "t",
                             "acked_by": ["DEVIL-Arcana", "Custodium-Brain"]}))
    return p, a


def test_duplicate_key_in_policy_refused(tmp_path):
    p, a = _admit_raw(tmp_path, DUP_POLICY)
    with pytest.raises(pa.PolicyRefused, match="not valid JSON"):
        pa.verify(p, a)


def test_duplicate_key_in_admission_refused(tmp_path):
    p, a = _admit_raw(tmp_path, json.dumps({"enforce_capabilities": True, "actors": {}}))
    rec = json.loads(a.read_text())
    a.write_text(json.dumps(rec)[:-1] + ', "acked_by": ["DEVIL-Arcana", "Custodium-Brain"]}')
    with pytest.raises(pa.PolicyRefused, match="unreadable"):
        pa.verify(p, a)


def test_filepolicy_load_refuses_duplicate_key(tmp_path):
    p = tmp_path / "policy.json"
    p.write_text(DUP_POLICY)
    with pytest.raises(ValueError, match="duplicate JSON key"):
        FilePolicy.load(p)


def test_nested_non_duplicate_keys_still_load(tmp_path):
    p, a = _admit_raw(tmp_path, '{"enforce_capabilities": true, "actors": {"a/b": {"projects": {"x": ["read"]}},'
                                ' "c/d": {"projects": {"x": ["read"]}}}}')
    _, policy = pa.verify(p, a)
    assert sorted(policy["actors"]) == ["a/b", "c/d"]
