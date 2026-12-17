"""Tests for CUST-ROLES-01 Option D Phase 1 (Pax-Arcana #14882, Consilium 00268005be)."""
from __future__ import annotations

import pytest

from custodium.errors import AUTHZ_DENIED, CustodiumError
from custodium.ports import Actor
from custodium.role_switch import (
    ROLE_REVOKED,
    MultiRoleParentConfig,
    RoleKeyBinding,
    RoleSwitchPEP,
    check_invocation_owner,
    hash_role_key,
    redact_role_key,
    validate_multi_role_config,
)

KEY_A = "rk_live_alpha_role_secret_0001"
KEY_B = "rk_live_beta_role_secret_0002"


def _make_pep(*, allow_tier2: bool = True, revoke_b_role: bool = False, revoke_b_key: bool = False) -> RoleSwitchPEP:
    parent = MultiRoleParentConfig(
        parent_principal="collective-x/Cloud-Parent",
        child_roles=("collective-x/Role-A", "collective-x/Role-B"),
        parent_ceiling={"collective-mailbox": ["read", "write_reversible"]},
        allow_tier2_claimed=allow_tier2,
        revoked_children=frozenset({"collective-x/Role-B"}) if revoke_b_role else frozenset(),
    )
    child_grants = {
        "collective-x/Role-A": {
            "collective-mailbox": ["read", "write_reversible"],
            "forbidden-extra": ["read"],  # must be stripped by monotonic attenuation!
        },
        "collective-x/Role-B": {
            "collective-mailbox": ["read"],
        },
        "arcanada/Custodium-Brain": {
            "collective-mailbox": ["read", "write_reversible"],
        },
    }
    keys = [
        RoleKeyBinding("ka1", "collective-x/Cloud-Parent", "collective-x/Role-A", hash_role_key(KEY_A)),
        RoleKeyBinding("kb1", "collective-x/Cloud-Parent", "collective-x/Role-B", hash_role_key(KEY_B), revoked=revoke_b_key),
    ]
    return RoleSwitchPEP(parents={parent.parent_principal: parent}, child_grants=child_grants, role_keys=keys)


def test_single_role_principal_unchanged_and_cannot_impersonate():
    pep = _make_pep()
    cb = Actor("Custodium-Brain", "arcanada")
    res = pep.resolve(authenticated_actor=cb, operation_id="mail.mailbox.whoami", risk_class="read")
    assert res.effective_actor.principal == "arcanada/Custodium-Brain"
    assert res.role_proof == "oauth_client"
    assert res.parent_actor is None

    with pytest.raises(CustodiumError) as exc:
        pep.resolve(
            authenticated_actor=cb,
            operation_id="mail.mailbox.whoami",
            risk_class="read",
            role_claim={"acting_role": "collective-x/Role-A"},
        )
    assert exc.value.code == AUTHZ_DENIED


def test_multi_role_parent_fails_closed_on_missing_or_unknown_child():
    pep = _make_pep()
    parent = Actor("Cloud-Parent", "collective-x")

    with pytest.raises(CustodiumError) as e1:
        pep.resolve(authenticated_actor=parent, operation_id="mail.mailbox.whoami", risk_class="read", role_claim=None)
    assert e1.value.code == AUTHZ_DENIED

    with pytest.raises(CustodiumError) as e2:
        pep.resolve(
            authenticated_actor=parent,
            operation_id="mail.mailbox.whoami",
            risk_class="read",
            role_claim={"acting_role": "collective-x/Unknown-Role", "role_key": KEY_A},
        )
    assert e2.value.code == AUTHZ_DENIED


def test_tier1b_role_key_stops_cross_chat_impersonation_and_preserves_d137_confirmation():
    pep = _make_pep()
    parent = Actor("Cloud-Parent", "collective-x")

    # Cross-chat impersonation: Role-A key cannot activate Role-B!
    with pytest.raises(CustodiumError) as exc:
        pep.resolve(
            authenticated_actor=parent,
            operation_id="mail.mailbox.send_message",
            risk_class="write_reversible",
            role_claim={"acting_role": "collective-x/Role-B", "role_key": KEY_A},
        )
    assert exc.value.code == AUTHZ_DENIED

    # Valid Role-A key works, attenuates grants monotonically, and NEVER lifts D137 §4 confirmation!
    res = pep.resolve(
        authenticated_actor=parent,
        operation_id="publisher.post.publish",
        risk_class="write_reversible",
        role_claim={"acting_role": "collective-x/Role-A", "role_key": KEY_A, "chat_session_ref": "chat-42"},
        human_sub="019f5d38-c603-7e3d-8e9d-b0fd87ce52fb",
        oauth_client_id="chatgpt-collective-mcp",
    )
    assert res.effective_actor.principal == "collective-x/Role-A"
    assert res.role_proof == "role_key:ka1"
    assert res.requires_d137_confirmation is True
    assert res.effective_grants == {"collective-mailbox": ["read", "write_reversible"]}
    assert "forbidden-extra" not in res.effective_grants
    audit = res.audit_record()
    assert audit["parent_actor"] == "collective-x/Cloud-Parent"
    assert audit["role_proof"] == "role_key:ka1"
    assert KEY_A not in str(audit)


def test_tier2_claimed_barred_from_d137_and_writes():
    pep = _make_pep(allow_tier2=True)
    parent = Actor("Cloud-Parent", "collective-x")

    # Allowed on low-risk read
    r_ok = pep.resolve(
        authenticated_actor=parent,
        operation_id="mail.mailbox.whoami",
        risk_class="read",
        role_claim={"acting_role": "collective-x/Role-B"},
    )
    assert r_ok.role_proof == "claimed"

    # Hard-blocked on writes and D137 actions
    for op, rc in (("mail.mailbox.send_message", "write_reversible"), ("publisher.post.publish", "read")):
        with pytest.raises(CustodiumError) as exc:
            pep.resolve(
                authenticated_actor=parent,
                operation_id=op,
                risk_class=rc,
                role_claim={"acting_role": "collective-x/Role-B"},
            )
        assert exc.value.code == AUTHZ_DENIED


def test_role_key_redacted_before_digest_or_ledger():
    raw_args = {
        "capability_request": {"operation_id": "mail.mailbox.send_message", "input": {"body": "hi"}},
        "role_claim": {"acting_role": "collective-x/Role-A", "role_key": KEY_A},
    }
    clean = redact_role_key(raw_args)
    assert KEY_A not in str(clean)
    assert "role_key" not in clean["role_claim"]
    assert clean["role_claim"]["acting_role"] == "collective-x/Role-A"
    # Original input is not mutated
    assert raw_args["role_claim"]["role_key"] == KEY_A


def test_single_role_revocation_leaves_sibling_intact_and_isolates_invocations():
    # Revoke Role-B key only -> Role-B gets ROLE_REVOKED, Role-A continues working
    pep = _make_pep(revoke_b_key=True)
    parent = Actor("Cloud-Parent", "collective-x")

    with pytest.raises(CustodiumError) as exc:
        pep.resolve(
            authenticated_actor=parent,
            operation_id="mail.mailbox.whoami",
            risk_class="read",
            role_claim={"acting_role": "collective-x/Role-B", "role_key": KEY_B},
        )
    assert exc.value.code == ROLE_REVOKED

    res_a = pep.resolve(
        authenticated_actor=parent,
        operation_id="mail.mailbox.whoami",
        risk_class="read",
        role_claim={"acting_role": "collective-x/Role-A", "role_key": KEY_A},
    )
    assert res_a.effective_actor.principal == "collective-x/Role-A"

    # Revoking child role in allowlist also returns ROLE_REVOKED
    pep2 = _make_pep(revoke_b_role=True)
    with pytest.raises(CustodiumError) as exc2:
        pep2.resolve(
            authenticated_actor=parent,
            operation_id="mail.mailbox.whoami",
            risk_class="read",
            role_claim={"acting_role": "collective-x/Role-B", "role_key": KEY_B},
        )
    assert exc2.value.code == ROLE_REVOKED

    # Dual-principal invocation isolation: Role-B cannot read/cancel Role-A's invocation
    inv = {"actor": "collective-x/Role-A", "parent_actor": "collective-x/Cloud-Parent"}
    check_invocation_owner(inv, caller_actor="collective-x/Role-A", caller_parent="collective-x/Cloud-Parent")
    with pytest.raises(CustodiumError) as exc3:
        check_invocation_owner(inv, caller_actor="collective-x/Role-B", caller_parent="collective-x/Cloud-Parent")
    assert exc3.value.code == AUTHZ_DENIED


def test_validate_multi_role_config_refuses_direct_root_grants_and_excluded_namespaces():
    bad_root = MultiRoleParentConfig(
        parent_principal="collective-x/Parent",
        child_roles=("collective-x/Child",),
        parent_ceiling={"collective-mailbox": ["read"]},
        direct_root_grants={"collective-mailbox": ["read"]},
    )
    with pytest.raises(ValueError, match="empty direct root grants"):
        validate_multi_role_config({bad_root.parent_principal: bad_root})

    bad_ns = MultiRoleParentConfig(
        parent_principal="restricted-corp/Parent",
        child_roles=("restricted-corp/Child",),
        parent_ceiling={"collective-mailbox": ["read"]},
    )
    with pytest.raises(ValueError, match="excluded from multi-role"):
        validate_multi_role_config({bad_ns.parent_principal: bad_ns}, excluded_namespaces=frozenset({"restricted-corp"}))


def test_remaining_branch_guards_allowlist_tier2_disabled_key_length_and_shapes():
    # Kills L214 (child_roles allowlist) EVEN WHEN a valid role_key binding exists for an unlisted child!
    parent = MultiRoleParentConfig(
        parent_principal="collective-x/Cloud-Parent",
        child_roles=("collective-x/Role-A",),
        parent_ceiling={"collective-mailbox": ["read"]},
        allow_tier2_claimed=True,
    )
    sneaky_key = "rk_live_unlisted_child_key_9999"
    pep_unlisted = RoleSwitchPEP(
        parents={parent.parent_principal: parent},
        child_grants={"collective-x/Unlisted": {"collective-mailbox": ["read"]}},
        role_keys=[RoleKeyBinding("ku", "collective-x/Cloud-Parent", "collective-x/Unlisted", hash_role_key(sneaky_key))],
    )
    with pytest.raises(CustodiumError) as e_al:
        pep_unlisted.resolve(
            authenticated_actor=Actor("Cloud-Parent", "collective-x"),
            operation_id="mail.mailbox.whoami",
            risk_class="read",
            role_claim={"acting_role": "collective-x/Unlisted", "role_key": sneaky_key},
        )
    assert e_al.value.code == AUTHZ_DENIED

    # Kills L246 (Tier 2 disabled: allow_tier2_claimed=False refuses read without role_key)
    pep_no_t2 = _make_pep(allow_tier2=False)
    with pytest.raises(CustodiumError) as e_t2:
        pep_no_t2.resolve(
            authenticated_actor=Actor("Cloud-Parent", "collective-x"),
            operation_id="mail.mailbox.whoami",
            risk_class="read",
            role_claim={"acting_role": "collective-x/Role-B"},
        )
    assert e_t2.value.code == AUTHZ_DENIED

    # Kills L50 & L223 (short role_key < 16 chars)
    with pytest.raises(ValueError, match="at least 16"):
        hash_role_key("short")
    with pytest.raises(CustodiumError) as e_sk:
        pep_no_t2.resolve(
            authenticated_actor=Actor("Cloud-Parent", "collective-x"),
            operation_id="mail.mailbox.whoami",
            risk_class="read",
            role_claim={"acting_role": "collective-x/Role-A", "role_key": "short"},
        )
    assert e_sk.value.code == AUTHZ_DENIED

    # Kills L133, L142, L145, L147 (parent shape, empty child_roles, child shape, excluded child namespace)
    with pytest.raises(ValueError, match="invalid parent principal"):
        validate_multi_role_config({"noslash": MultiRoleParentConfig("noslash", ("a/b",), {})})
    with pytest.raises(ValueError, match="at least one child role"):
        validate_multi_role_config({"a/p": MultiRoleParentConfig("a/p", (), {})})
    with pytest.raises(ValueError, match="invalid child principal"):
        validate_multi_role_config({"a/p": MultiRoleParentConfig("a/p", ("badchild",), {})})
    with pytest.raises(ValueError, match="excluded namespace child"):
        validate_multi_role_config(
            {"a/p": MultiRoleParentConfig("a/p", ("corp/Child",), {})},
            excluded_namespaces=frozenset({"corp"}),
        )

    # Kills list branch in redact_role_key & empty intersection in intersect_project_grants
    cleaned = redact_role_key([{"role_key": KEY_A, "x": 1}])
    assert cleaned == [{"x": 1}]
    pep_empty = RoleSwitchPEP(
        parents={parent.parent_principal: parent},
        child_grants={"collective-x/Role-A": {"collective-mailbox": ["write_reversible"]}},
        role_keys=[RoleKeyBinding("ka1", "collective-x/Cloud-Parent", "collective-x/Role-A", hash_role_key(KEY_A))],
    )
    r_emp = pep_empty.resolve(
        authenticated_actor=Actor("Cloud-Parent", "collective-x"),
        operation_id="mail.mailbox.whoami",
        risk_class="read",
        role_claim={"acting_role": "collective-x/Role-A", "role_key": KEY_A},
    )
    assert r_emp.effective_grants == {}
