"""H-Custodium-Brain-20261216-5: actor namespace & secrets-map parity verification."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "deploy" / "examples"
PROD_POLICY = EXAMPLES / "policy" / "prod-policy.json"
SECRETS_MAP = EXAMPLES / "secrets-map.json"
MAILBOX_SEED = EXAMPLES / "seed" / "projects" / "collective-mailbox.json"

ALLOWED_NAMESPACES = frozenset(
    {
        "arcanada",
        "knowledge-collective",
        "collective-2",
        "example-space",
        "talomnia",
        "foodammo",
        "initiative10",
        "cubrim",
        "adar",
        "angryrobot",
    }
)
_ENV_VAR_RE = re.compile(r"^MBX_[A-Z0-9_]+$")
_ACTOR_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def check_actor_namespace_and_secrets_parity(
    policy_doc: dict,
    secrets_map: dict[str, str],
    mailbox_card: dict,
    *,
    allowed_namespaces: frozenset[str] = ALLOWED_NAMESPACES,
) -> list[str]:
    """Return a list of parity errors; empty list means full parity holds."""
    errors: list[str] = []
    actors = policy_doc.get("actors")
    if not isinstance(actors, dict):
        return ["policy.actors must be an object"]

    mailbox_actors: set[str] = set()
    for principal, grant in actors.items():
        if not isinstance(principal, str) or principal.count("/") != 1:
            errors.append(f"invalid principal format: {principal!r}")
            continue
        ns, actor_id = principal.split("/", 1)
        if ns not in allowed_namespaces:
            errors.append(f"principal {principal!r} has disallowed namespace {ns!r}")
        if not _ACTOR_ID_RE.match(actor_id):
            errors.append(f"principal {principal!r} has invalid actor_id {actor_id!r}")
        projs = (grant or {}).get("projects", {})
        if isinstance(projs, dict) and "collective-mailbox" in projs:
            mailbox_actors.add(principal)
            expected_ref = f"mailbox.{actor_id.lower()}"
            env_var = secrets_map.get(expected_ref)
            if not env_var:
                errors.append(f"missing secrets-map slot {expected_ref!r} for {principal!r}")
            elif not _ENV_VAR_RE.match(env_var):
                errors.append(f"invalid secrets-map env var {env_var!r} for {expected_ref!r}")

    expected_refs = {f"mailbox.{p.split('/', 1)[1].lower()}" for p in mailbox_actors}
    extra_refs = sorted(k for k in secrets_map if k.startswith("mailbox.") and k not in expected_refs)
    for ref in extra_refs:
        errors.append(f"orphan mailbox secret_ref {ref!r} in secrets-map with no policy actor")

    for op in mailbox_card.get("operations", []):
        op_id = op.get("operation_id", "<unknown>")
        callers = op.get("exec", {}).get("adapter", {}).get("config", {}).get("auth", {}).get("callers", {})
        caller_set = set(callers)
        missing = sorted(mailbox_actors - caller_set)
        extra = sorted(caller_set - mailbox_actors)
        if missing:
            errors.append(f"{op_id}: missing seed callers for policy actors {missing}")
        if extra:
            errors.append(f"{op_id}: orphan seed callers not in policy {extra}")
        for principal, binding in callers.items():
            if "/" not in principal:
                continue
            actor_id = principal.split("/", 1)[1]
            expected_ref = f"mailbox.{actor_id.lower()}"
            if binding.get("secret_ref") != expected_ref:
                errors.append(f"{op_id}: {principal} secret_ref={binding.get('secret_ref')!r} != {expected_ref!r}")
            if binding.get("identity") != actor_id.lower():
                errors.append(f"{op_id}: {principal} identity={binding.get('identity')!r} != {actor_id.lower()!r}")
            if binding.get("secret_ref") not in secrets_map:
                errors.append(f"{op_id}: {principal} secret_ref {binding.get('secret_ref')!r} missing from secrets-map")
    return errors


def test_prod_policy_actor_namespace_and_secrets_map_parity():
    policy_doc = json.loads(PROD_POLICY.read_text(encoding="utf-8"))
    secrets_map = json.loads(SECRETS_MAP.read_text(encoding="utf-8"))
    mailbox_card = json.loads(MAILBOX_SEED.read_text(encoding="utf-8"))
    assert len(mailbox_card["operations"]) == 25
    errors = check_actor_namespace_and_secrets_parity(policy_doc, secrets_map, mailbox_card)
    assert errors == [], "\n".join(errors)


@pytest.mark.parametrize(
    "bad_policy,bad_smap,expected_substr",
    [
        (
            {"actors": {"unknown-ns/rogue": {"projects": {"collective-mailbox": ["read"]}}}},
            {"mailbox.rogue": "MBX_ROGUE"},
            "disallowed namespace",
        ),
        (
            {"actors": {"arcanada/new-bot": {"projects": {"collective-mailbox": ["read"]}}}},
            {},
            "missing secrets-map slot",
        ),
        (
            {"actors": {}},
            {"mailbox.orphan": "MBX_ORPHAN"},
            "orphan mailbox secret_ref",
        ),
    ],
)
def test_parity_check_fails_closed_on_namespace_or_secrets_drift(bad_policy, bad_smap, expected_substr):
    errors = check_actor_namespace_and_secrets_parity(bad_policy, bad_smap, {"operations": []})
    assert any(expected_substr in e for e in errors), errors
