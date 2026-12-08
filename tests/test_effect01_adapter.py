"""End-to-end verification of Wave-2 EFFECT-01 (C137 dod.json EFFECT-01-1..4).

Covers:
  - EFFECT-01-1: Admitted scoped file create/update and explicit synthetic-recipient mail
    send/reply with persisted original intent, binding, and effect identity before dispatch.
  - EFFECT-01-2: Bounded authorized file write (confined root, size cap, exact path/revision/sha256)
    and authorized synthetic-recipient mail send/reply (strict synthetic allowlist, no bulk
    messaging) with exact resulting identity and verification under current rights.
  - EFFECT-01-3: Interrupted/lost-response recovery reconciling by effect identity OR preserving
    OUTCOME_UNKNOWN without duplicate dispatch; changed intent returns IDEMPOTENCY_CONFLICT;
    unsupported provider guarantees fail closed.
  - EFFECT-01-4: Current dispatch/release revocation (AuthArcanaAuthPort / AuthBackedPolicy) and
    wrong-recipient / wrong-resource denial preventing unauthorized disclosure or effects
    (target_call_count == 0); explicit sent_copy / accepted / delivered evidence distinction.
"""

from __future__ import annotations

import hashlib
import uuid
from pathlib import Path
from typing import Any

import pytest

from custodium.adapters_effect import (
    EFFECT_ADAPTER_KIND,
    EffectMode,
    ScopedEffectAdapter,
    SyntheticMailSink,
    file_effect_input_schema,
    file_effect_output_schema,
    mail_effect_input_schema,
    mail_effect_output_schema,
)
from custodium.auth_arcana_port import AuthArcanaAuthPort
from custodium.catalog import Catalog
from custodium.errors import (
    AUTHZ_DENIED,
    IDEMPOTENCY_CONFLICT,
    INVALID_ARGUMENTS,
    NOT_FOUND,
    OUTCOME_UNKNOWN,
    STALE_CONTRACT,
    UNAVAILABLE,
    CustodiumError,
)
from custodium.gateway import Gateway
from custodium.ports import CallContext, FilePolicy, MemorySecrets


PROJECT_ID = "effect-workspace"
NAMESPACE = "arcana"
ACTOR_ID = "alice"
PRINCIPAL = f"{NAMESPACE}/{ACTOR_ID}"
SYNTHETIC_RECIPIENT = "inbox-alpha@synthetic.invalid"
OTHER_SYNTHETIC = "inbox-beta@synthetic.invalid"


def _code_of(fn) -> CustodiumError:
    with pytest.raises(CustodiumError) as ei:
        fn()
    return ei.value


def _v1_request(op: dict[str, Any], *, input_data: dict[str, Any], idempotency_key: str | None = None) -> dict[str, Any]:
    req: dict[str, Any] = {
        "schema_version": "1",
        "request_id": str(uuid.uuid4()),
        "trace_id": str(uuid.uuid4()),
        "operation_id": op["operation_id"],
        "operation_version": op["version"],
        "contract_digest": op["contract_digest"],
        "context": {
            "project_id": op["project_id"],
            "environment": "test",
            "purpose": "effect01-verification",
        },
        "input": input_data,
        "mandate_ref": None,
    }
    if idempotency_key is not None:
        req["idempotency_key"] = idempotency_key
    return req


def _make_effect_card(
    *,
    file_idempotency: str = "reconcile_only",
    mail_send_idempotency: str = "target_key",
    mail_reply_idempotency: str = "reconcile_only",
    file_fault: str | None = None,
    mail_send_fault: str | None = None,
    mail_reply_fault: str | None = None,
    allowed_prefixes: list[str] | None = None,
    allowed_recipients: list[str] | None = None,
    file_max_bytes: int = 1024,
    mail_max_bytes: int = 1024,
    required_guarantees: list[str] | None = None,
    personal_auth: bool = True,
) -> dict[str, Any]:
    auth_block = (
        {
            "header": "Authorization",
            "identity_field": "name",
            "callers": {
                PRINCIPAL: {
                    "secret_ref": "synthetic-alice-binding",
                    "identity": ACTOR_ID,
                    "epoch": 1,
                }
            },
        }
        if personal_auth
        else None
    )

    def _cfg(
        mode: EffectMode,
        *,
        fault: str | None = None,
        max_bytes: int = 1024,
        prefixes: list[str] | None = None,
        recipients: list[str] | None = None,
    ) -> dict[str, Any]:
        c: dict[str, Any] = {"mode": mode.value, "max_bytes": max_bytes}
        if fault is not None:
            c["fault"] = fault
        if prefixes is not None:
            c["allowed_prefixes"] = prefixes
        if recipients is not None:
            c["allowed_recipients"] = recipients
        if required_guarantees is not None:
            c["required_guarantees"] = list(required_guarantees)
        if auth_block is not None:
            c["auth"] = auth_block
        return c

    return {
        "project_id": PROJECT_ID,
        "namespace": NAMESPACE,
        "operations": [
            {
                "operation_id": "files.create",
                "version": "1",
                "doc": {"title": "Create scoped file", "purpose": "Create a bounded file under the confined root"},
                "exec": {
                    "risk_class": "write_reversible",
                    "idempotency": file_idempotency,
                    "direct_call": True,
                    "input_schema": file_effect_input_schema(is_update=False),
                    "output_schema": file_effect_output_schema(),
                    "adapter": {
                        "kind": EFFECT_ADAPTER_KIND,
                        "config": _cfg(
                            EffectMode.FILE_CREATE,
                            fault=file_fault,
                            max_bytes=file_max_bytes,
                            prefixes=allowed_prefixes,
                        ),
                    },
                },
            },
            {
                "operation_id": "files.update",
                "version": "1",
                "doc": {"title": "Update scoped file", "purpose": "Update a bounded file under the confined root"},
                "exec": {
                    "risk_class": "write_reversible",
                    "idempotency": file_idempotency,
                    "direct_call": True,
                    "input_schema": file_effect_input_schema(is_update=True),
                    "output_schema": file_effect_output_schema(),
                    "adapter": {
                        "kind": EFFECT_ADAPTER_KIND,
                        "config": _cfg(
                            EffectMode.FILE_UPDATE,
                            fault=file_fault,
                            max_bytes=file_max_bytes,
                            prefixes=allowed_prefixes,
                        ),
                    },
                },
            },
            {
                "operation_id": "mail.send",
                "version": "1",
                "doc": {"title": "Send synthetic mail", "purpose": "Send a single message to a synthetic recipient"},
                "exec": {
                    "risk_class": "write_irreversible",
                    "idempotency": mail_send_idempotency,
                    "direct_call": True,
                    "input_schema": mail_effect_input_schema(is_reply=False),
                    "output_schema": mail_effect_output_schema(),
                    "adapter": {
                        "kind": EFFECT_ADAPTER_KIND,
                        "config": _cfg(
                            EffectMode.MAIL_SEND,
                            fault=mail_send_fault,
                            max_bytes=mail_max_bytes,
                            recipients=allowed_recipients,
                        ),
                    },
                },
            },
            {
                "operation_id": "mail.reply",
                "version": "1",
                "doc": {"title": "Reply to synthetic mail", "purpose": "Reply within a synthetic recipient thread"},
                "exec": {
                    "risk_class": "write_irreversible",
                    "idempotency": mail_reply_idempotency,
                    "direct_call": True,
                    "input_schema": mail_effect_input_schema(is_reply=True),
                    "output_schema": mail_effect_output_schema(),
                    "adapter": {
                        "kind": EFFECT_ADAPTER_KIND,
                        "config": _cfg(
                            EffectMode.MAIL_REPLY,
                            fault=mail_reply_fault,
                            max_bytes=mail_max_bytes,
                            recipients=allowed_recipients,
                        ),
                    },
                },
            },
        ],
    }


def _build_env(
    tmp_path: Path,
    *,
    card_kwargs: dict[str, Any] | None = None,
    adapter_kwargs: dict[str, Any] | None = None,
    mail_sink: SyntheticMailSink | None = None,
):
    tmp_path.mkdir(parents=True, exist_ok=True)
    catalog = Catalog(tmp_path / "catalog.db")
    card = _make_effect_card(
        allowed_prefixes=["notes/", "reports/"],
        allowed_recipients=[SYNTHETIC_RECIPIENT],
        **(card_kwargs or {}),
    )
    catalog.register_project(card)

    auth = AuthArcanaAuthPort(default_namespace=NAMESPACE)
    bearer = f"tok-{uuid.uuid4().hex}"
    auth.register_binding(bearer, actor_id=ACTOR_ID, namespace=NAMESPACE, expected_identity=ACTOR_ID)
    actor = auth.authenticate(bearer)
    assert actor is not None

    base_policy = FilePolicy(
        actors={
            PRINCIPAL: {
                "projects": {PROJECT_ID: ["read", "write_reversible", "write_irreversible"]},
                "programs": ["*"],
            }
        }
    )
    policy = auth.wrap_policy(base_policy)

    sink = mail_sink if mail_sink is not None else SyntheticMailSink()
    file_root = tmp_path / "confined_files"
    state_path = tmp_path / "effect_state.json"
    akw: dict[str, Any] = {
        "file_root": file_root,
        "state_path": state_path,
        "max_file_bytes": 1024,
        "allowed_file_prefixes": ("notes/", "reports/"),
        "mail_sink": sink,
        "allowed_recipients": (SYNTHETIC_RECIPIENT,),
    }
    akw.update(adapter_kwargs or {})
    adapter = ScopedEffectAdapter(**akw)

    secrets = MemorySecrets({"synthetic-alice-binding": "synthetic-unused-credential"})
    gateway = Gateway(catalog, policy, secrets, {EFFECT_ADAPTER_KIND: adapter})
    return catalog, auth, policy, adapter, sink, gateway, actor


# ================================================================ EFFECT-01-1


def test_effect01_1_persists_intent_binding_and_effect_identity_before_dispatch(tmp_path: Path):
    """EFFECT-01-1: Original intent, binding fingerprint, and effect identity (call_key) are
    persisted in the Gateway durable ledger BEFORE the adapter touches any file or mail target."""
    catalog, _auth, _policy, adapter, _sink, gateway, actor = _build_env(tmp_path)
    snapshots: list[dict[str, Any]] = []

    class ObservingAdapter:
        def invoke(self, op: dict, args: dict, ctx: CallContext):
            inv = catalog.ledger_get(ctx.invocation_id)
            assert inv is not None
            snapshots.append(
                {
                    "operation_id": op["operation_id"],
                    "ledger_state": inv["state"],
                    "request_digest": inv["request_digest"],
                    "step_count": len(inv["steps"]),
                    "step_state": inv["steps"][0]["state"],
                    "step_call_key": inv["steps"][0]["call_key"],
                    "ctx_call_key": ctx.call_key,
                    "step_binding": inv["steps"][0]["_binding"],
                    "step_args_digest": inv["steps"][0]["args_digest"],
                    "target_calls_before_apply": adapter.target_call_count,
                }
            )
            return adapter.invoke(op, args, ctx)

        def reconcile(self, op: dict, args: dict, ctx: CallContext):
            return adapter.reconcile(op, args, ctx)

    gateway.adapters[EFFECT_ADAPTER_KIND] = ObservingAdapter()

    # 1. File create
    op_create = catalog.operation(PROJECT_ID, "files.create")
    res_create = gateway.execute(
        actor,
        {
            "capability_request": _v1_request(
                op_create,
                input_data={"path": "notes/plan.txt", "content": "v1"},
                idempotency_key="eff1-file-create",
            )
        },
    )
    assert res_create["state"] == "succeeded"

    # 2. File update
    op_update = catalog.operation(PROJECT_ID, "files.update")
    res_update = gateway.execute(
        actor,
        {
            "capability_request": _v1_request(
                op_update,
                input_data={"path": "notes/plan.txt", "content": "v2", "expected_revision": 1},
                idempotency_key="eff1-file-update",
            )
        },
    )
    assert res_update["state"] == "succeeded"

    # 3. Mail send
    op_send = catalog.operation(PROJECT_ID, "mail.send")
    res_send = gateway.execute(
        actor,
        {
            "capability_request": _v1_request(
                op_send,
                input_data={"to": SYNTHETIC_RECIPIENT, "subject": "Hello", "body": "Synthetic body"},
                idempotency_key="eff1-mail-send",
            )
        },
    )
    assert res_send["state"] == "succeeded"

    # 4. Mail reply
    op_reply = catalog.operation(PROJECT_ID, "mail.reply")
    res_reply = gateway.execute(
        actor,
        {
            "capability_request": _v1_request(
                op_reply,
                input_data={
                    "to": SYNTHETIC_RECIPIENT,
                    "subject": "Re: Hello",
                    "body": "Synthetic reply",
                    "in_reply_to": res_send["result"]["message_id"],
                },
                idempotency_key="eff1-mail-reply",
            )
        },
    )
    assert res_reply["state"] == "succeeded"

    assert [s["operation_id"] for s in snapshots] == ["files.create", "files.update", "mail.send", "mail.reply"]
    for idx, snap in enumerate(snapshots):
        assert snap["ledger_state"] == "running"
        assert snap["request_digest"].startswith("sha256:")
        assert snap["step_count"] == 1
        assert snap["step_state"] == "dispatched"
        assert snap["step_call_key"] == snap["ctx_call_key"]
        assert isinstance(snap["step_binding"], str) and len(snap["step_binding"]) == 64
        assert snap["step_args_digest"].startswith("sha256:")
        assert snap["target_calls_before_apply"] == idx


# ================================================================ EFFECT-01-2


def test_effect01_2_bounded_file_write_and_synthetic_mail_identity_verification(tmp_path: Path):
    """EFFECT-01-2: Authorized bounded file write and synthetic-recipient mail send/reply return
    exact resulting resource/message identity and verify cleanly under current rights."""
    catalog, _auth, _policy, adapter, sink, gateway, actor = _build_env(tmp_path)

    # Bounded file create + verify exact path/revision/sha256
    op_create = catalog.operation(PROJECT_ID, "files.create")
    body_v1 = "bounded artifact line 1\n"
    out_create = gateway.execute(
        actor,
        {
            "capability_request": _v1_request(
                op_create,
                input_data={"path": "reports/summary.txt", "content": body_v1},
                idempotency_key="eff2-file-create",
            )
        },
    )
    assert out_create["state"] == "succeeded"
    r1 = out_create["result"]
    expected_sha1 = "sha256:" + hashlib.sha256(body_v1.encode("utf-8")).hexdigest()
    assert r1["resource_kind"] == "file"
    assert r1["action"] == "create"
    assert r1["path"] == "reports/summary.txt"
    assert r1["revision"] == 1
    assert r1["sha256"] == expected_sha1
    assert r1["size_bytes"] == len(body_v1.encode("utf-8"))
    assert adapter.verify_file("reports/summary.txt") == {
        "path": "reports/summary.txt",
        "revision": 1,
        "sha256": expected_sha1,
        "size_bytes": len(body_v1.encode("utf-8")),
    }

    # Bounded file update increments revision and updates sha256
    op_update = catalog.operation(PROJECT_ID, "files.update")
    body_v2 = "bounded artifact line 2\n"
    out_update = gateway.execute(
        actor,
        {
            "capability_request": _v1_request(
                op_update,
                input_data={"path": "reports/summary.txt", "content": body_v2, "expected_revision": 1},
                idempotency_key="eff2-file-update",
            )
        },
    )
    assert out_update["state"] == "succeeded"
    r2 = out_update["result"]
    expected_sha2 = "sha256:" + hashlib.sha256(body_v2.encode("utf-8")).hexdigest()
    assert r2["revision"] == 2
    assert r2["sha256"] == expected_sha2
    assert adapter.verify_file("reports/summary.txt")["revision"] == 2

    # Stale expected_revision refused without mutating disk
    writes_before = adapter.file_write_count
    err_stale = _code_of(
        lambda: gateway.execute(
            actor,
            {
                "capability_request": _v1_request(
                    op_update,
                    input_data={"path": "reports/summary.txt", "content": "stale", "expected_revision": 1},
                    idempotency_key="eff2-file-stale",
                )
            },
        )
    )
    assert err_stale.code == STALE_CONTRACT
    assert adapter.file_write_count == writes_before

    # Oversize write rejected by size cap with zero target writes
    err_big = _code_of(
        lambda: gateway.execute(
            actor,
            {
                "capability_request": _v1_request(
                    op_create,
                    input_data={"path": "reports/too-big.txt", "content": "x" * 2048},
                    idempotency_key="eff2-file-big",
                )
            },
        )
    )
    assert err_big.code == INVALID_ARGUMENTS
    assert adapter.file_write_count == writes_before
    assert not (adapter.file_root / "reports/too-big.txt").exists()

    # Synthetic-recipient mail send + reply
    op_send = catalog.operation(PROJECT_ID, "mail.send")
    out_send = gateway.execute(
        actor,
        {
            "capability_request": _v1_request(
                op_send,
                input_data={"to": SYNTHETIC_RECIPIENT, "subject": "Cycle 10", "body": "Bounded notice"},
                idempotency_key="eff2-mail-send",
            )
        },
    )
    assert out_send["state"] == "succeeded"
    m1 = out_send["result"]
    assert m1["resource_kind"] == "mail_message"
    assert m1["action"] == "send"
    assert m1["recipient"] == SYNTHETIC_RECIPIENT
    assert m1["in_reply_to"] is None
    assert m1["body_sha256"] == "sha256:" + hashlib.sha256(b"Bounded notice").hexdigest()
    assert sink.get_message(m1["message_id"]) is not None

    op_reply = catalog.operation(PROJECT_ID, "mail.reply")
    reply_cr = _v1_request(
        op_reply,
        input_data={
            "to": SYNTHETIC_RECIPIENT,
            "subject": "Re: Cycle 10",
            "body": "Follow-up",
            "in_reply_to": m1["message_id"],
        },
        idempotency_key="eff2-mail-reply",
    )
    out_reply = gateway.execute(actor, {"capability_request": reply_cr})
    assert out_reply["state"] == "succeeded"
    m2 = out_reply["result"]
    assert m2["action"] == "reply"
    assert m2["thread_id"] == m1["thread_id"]
    assert m2["in_reply_to"] == m1["message_id"]

    # Verification under current rights via mode=status and idempotent replay (no duplicate dispatch)
    status = gateway.execute(actor, {"mode": "status", "invocation_id": out_reply["invocation_id"]})
    assert status["state"] == "succeeded" and status["result"] == m2
    replay = gateway.execute(actor, {"capability_request": reply_cr})
    assert replay["replayed"] is True and replay["result"] == m2
    assert sink.dispatch_count == 2


# ================================================================ EFFECT-01-3


def test_effect01_3_file_and_mail_lost_response_recovery_without_duplicate_dispatch(tmp_path: Path):
    """EFFECT-01-3: Lost-response recovery reconciles original file/mail effect by effect identity
    (and across adapter restart via durable state_path) without duplicate dispatch."""
    catalog, _auth, _policy, adapter, sink, gateway, actor = _build_env(
        tmp_path,
        card_kwargs={
            "file_idempotency": "reconcile_only",
            "file_fault": "lose_first_reply",
            "mail_send_idempotency": "target_key",
            "mail_send_fault": "lose_first_reply",
            "mail_reply_idempotency": "reconcile_only",
            "mail_reply_fault": "lose_first_reply",
        },
    )

    # 1. File create loses first reply -> OUTCOME_UNKNOWN -> reconcile settles with 0 duplicate writes
    op_create = catalog.operation(PROJECT_ID, "files.create")
    e_file = _code_of(
        lambda: gateway.execute(
            actor,
            {
                "capability_request": _v1_request(
                    op_create,
                    input_data={"path": "notes/recovered.txt", "content": "durable-once"},
                    idempotency_key="eff3-file-lost",
                )
            },
        )
    )
    assert e_file.code == OUTCOME_UNKNOWN
    file_inv_id = e_file.details["invocation_id"]
    assert adapter.file_write_count == 1

    # Simulate adapter restart by creating a new ScopedEffectAdapter reading the same durable state_path
    restarted_adapter = ScopedEffectAdapter(
        file_root=tmp_path / "confined_files",
        state_path=tmp_path / "effect_state.json",
        max_file_bytes=1024,
        allowed_file_prefixes=("notes/", "reports/"),
        mail_sink=sink,
        allowed_recipients=(SYNTHETIC_RECIPIENT,),
    )
    gateway.adapters[EFFECT_ADAPTER_KIND] = restarted_adapter

    resumed_file = gateway.execute(actor, {"mode": "resume", "invocation_id": file_inv_id})
    assert resumed_file["state"] == "succeeded"
    assert resumed_file["result"]["path"] == "notes/recovered.txt"
    assert resumed_file["result"]["revision"] == 1
    assert resumed_file["evidence"][0]["reconciled"] is True
    assert restarted_adapter.file_write_count == 0
    assert restarted_adapter.reconcile_call_count == 1

    # 2. Mail send (target_key) loses first reply -> resume deduplicates by effect_key without duplicate send
    op_send = catalog.operation(PROJECT_ID, "mail.send")
    e_send = _code_of(
        lambda: gateway.execute(
            actor,
            {
                "capability_request": _v1_request(
                    op_send,
                    input_data={"to": SYNTHETIC_RECIPIENT, "subject": "Lost reply", "body": "Once only"},
                    idempotency_key="eff3-mail-send-lost",
                )
            },
        )
    )
    assert e_send.code == OUTCOME_UNKNOWN
    send_inv_id = e_send.details["invocation_id"]
    assert sink.dispatch_count == 1

    resumed_send = gateway.execute(actor, {"mode": "resume", "invocation_id": send_inv_id})
    assert resumed_send["state"] == "succeeded"
    assert sink.dispatch_count == 1
    msg_id = resumed_send["result"]["message_id"]

    # 3. Mail reply (reconcile_only) loses first reply -> reconcile settles without duplicate send
    op_reply = catalog.operation(PROJECT_ID, "mail.reply")
    e_reply = _code_of(
        lambda: gateway.execute(
            actor,
            {
                "capability_request": _v1_request(
                    op_reply,
                    input_data={
                        "to": SYNTHETIC_RECIPIENT,
                        "subject": "Re: Lost reply",
                        "body": "Reply once only",
                        "in_reply_to": msg_id,
                    },
                    idempotency_key="eff3-mail-reply-lost",
                )
            },
        )
    )
    assert e_reply.code == OUTCOME_UNKNOWN
    reply_inv_id = e_reply.details["invocation_id"]
    assert sink.dispatch_count == 2

    resumed_reply = gateway.execute(actor, {"mode": "resume", "invocation_id": reply_inv_id})
    assert resumed_reply["state"] == "succeeded"
    assert resumed_reply["evidence"][0]["reconciled"] is True
    assert resumed_reply["result"]["in_reply_to"] == msg_id
    assert sink.dispatch_count == 2


def test_effect01_3_unreconciled_drop_preserves_outcome_unknown_without_duplicate_dispatch(tmp_path: Path):
    """EFFECT-01-3: When a reconcile_only effect cannot be found on the target after an interruption,
    Gateway preserves OUTCOME_UNKNOWN and does NOT re-dispatch."""
    catalog, _auth, _policy, adapter, sink, gateway, actor = _build_env(
        tmp_path,
        card_kwargs={
            "file_idempotency": "reconcile_only",
            "file_fault": "drop_before_apply",
            "mail_send_idempotency": "reconcile_only",
            "mail_send_fault": "drop_before_apply",
        },
    )

    op_create = catalog.operation(PROJECT_ID, "files.create")
    e1 = _code_of(
        lambda: gateway.execute(
            actor,
            {
                "capability_request": _v1_request(
                    op_create,
                    input_data={"path": "notes/dropped.txt", "content": "never-applied"},
                    idempotency_key="eff3-drop-file",
                )
            },
        )
    )
    assert e1.code == OUTCOME_UNKNOWN
    assert adapter.file_write_count == 0

    e2 = _code_of(lambda: gateway.execute(actor, {"mode": "resume", "invocation_id": e1.details["invocation_id"]}))
    assert e2.code == OUTCOME_UNKNOWN
    assert adapter.file_write_count == 0
    assert adapter.reconcile_call_count == 1
    assert catalog.ledger_get(e1.details["invocation_id"])["state"] == "outcome_unknown"

    op_send = catalog.operation(PROJECT_ID, "mail.send")
    m1 = _code_of(
        lambda: gateway.execute(
            actor,
            {
                "capability_request": _v1_request(
                    op_send,
                    input_data={"to": SYNTHETIC_RECIPIENT, "subject": "Drop", "body": "Dropped before apply"},
                    idempotency_key="eff3-drop-mail",
                )
            },
        )
    )
    assert m1.code == OUTCOME_UNKNOWN
    assert sink.dispatch_count == 0

    m2 = _code_of(lambda: gateway.execute(actor, {"mode": "resume", "invocation_id": m1.details["invocation_id"]}))
    assert m2.code == OUTCOME_UNKNOWN
    assert sink.dispatch_count == 0


def test_effect01_3_changed_intent_returns_idempotency_conflict(tmp_path: Path):
    """EFFECT-01-3: Reusing an idempotency_key (or effect_key) with changed intent returns
    IDEMPOTENCY_CONFLICT without dispatching a duplicate effect."""
    catalog, _auth, _policy, adapter, sink, gateway, actor = _build_env(tmp_path)

    op_create = catalog.operation(PROJECT_ID, "files.create")
    out = gateway.execute(
        actor,
        {
            "capability_request": _v1_request(
                op_create,
                input_data={"path": "notes/idem.txt", "content": "original-intent"},
                idempotency_key="eff3-conflict-file",
            )
        },
    )
    assert out["state"] == "succeeded"
    assert adapter.file_write_count == 1

    # Changed intent on same idempotency_key -> Gateway returns IDEMPOTENCY_CONFLICT
    err_gw = _code_of(
        lambda: gateway.execute(
            actor,
            {
                "capability_request": _v1_request(
                    op_create,
                    input_data={"path": "notes/idem.txt", "content": "mutated-intent"},
                    idempotency_key="eff3-conflict-file",
                )
            },
        )
    )
    assert err_gw.code == IDEMPOTENCY_CONFLICT
    assert adapter.file_write_count == 1

    # Direct adapter-level check: same effect_key with changed args also raises IDEMPOTENCY_CONFLICT
    original_call_key = out["result"]["effect_key"]
    ctx = CallContext(actor=actor, invocation_id=out["invocation_id"], call_key=original_call_key, secrets=gateway.secrets)
    err_adapter = _code_of(
        lambda: adapter.invoke(op_create, {"path": "notes/idem.txt", "content": "mutated-direct"}, ctx)
    )
    assert err_adapter.code == IDEMPOTENCY_CONFLICT
    assert adapter.file_write_count == 1

    # Mail changed intent
    op_send = catalog.operation(PROJECT_ID, "mail.send")
    out_m = gateway.execute(
        actor,
        {
            "capability_request": _v1_request(
                op_send,
                input_data={"to": SYNTHETIC_RECIPIENT, "subject": "Original", "body": "Body A"},
                idempotency_key="eff3-conflict-mail",
            )
        },
    )
    assert out_m["state"] == "succeeded"
    assert sink.dispatch_count == 1

    err_mail = _code_of(
        lambda: gateway.execute(
            actor,
            {
                "capability_request": _v1_request(
                    op_send,
                    input_data={"to": SYNTHETIC_RECIPIENT, "subject": "Original", "body": "Body B"},
                    idempotency_key="eff3-conflict-mail",
                )
            },
        )
    )
    assert err_mail.code == IDEMPOTENCY_CONFLICT
    assert sink.dispatch_count == 1


def test_effect01_3_unsupported_provider_guarantees_fail_closed(tmp_path: Path):
    """EFFECT-01-3: Unsupported idempotency modes or provider guarantees fail closed with
    UNAVAILABLE and zero target calls."""
    # Case 1: idempotency="unsupported" fails closed
    catalog1, _auth1, _pol1, adapter1, _sink1, gateway1, actor1 = _build_env(
        tmp_path / "c1",
        card_kwargs={"file_idempotency": "unsupported"},
    )
    op1 = catalog1.operation(PROJECT_ID, "files.create")
    e1 = _code_of(
        lambda: gateway1.execute(
            actor1,
            {"capability_request": _v1_request(op1, input_data={"path": "notes/u.txt", "content": "x"})},
        )
    )
    assert e1.code == UNAVAILABLE
    assert adapter1.target_call_count == 0

    # Case 2: unsupported required_guarantees (e.g. delivery_guarantee) fails closed
    catalog2, _auth2, _pol2, adapter2, _sink2, gateway2, actor2 = _build_env(
        tmp_path / "c2",
        card_kwargs={"required_guarantees": ["synthetic_allowlist", "delivery_guarantee"]},
    )
    op2 = catalog2.operation(PROJECT_ID, "mail.send")
    e2 = _code_of(
        lambda: gateway2.execute(
            actor2,
            {
                "capability_request": _v1_request(
                    op2,
                    input_data={"to": SYNTHETIC_RECIPIENT, "subject": "Hi", "body": "Test"},
                )
            },
        )
    )
    assert e2.code == UNAVAILABLE
    assert adapter2.target_call_count == 0

    # Case 3: mail sink lacks target_key idempotency when operation requires target_key
    no_idem_sink = SyntheticMailSink(supports_target_key=False, supports_reconcile=False)
    catalog3, _auth3, _pol3, adapter3, _sink3, gateway3, actor3 = _build_env(
        tmp_path / "c3",
        mail_sink=no_idem_sink,
    )
    op3_send = catalog3.operation(PROJECT_ID, "mail.send")
    e3 = _code_of(
        lambda: gateway3.execute(
            actor3,
            {
                "capability_request": _v1_request(
                    op3_send,
                    input_data={"to": SYNTHETIC_RECIPIENT, "subject": "Hi", "body": "Test"},
                )
            },
        )
    )
    assert e3.code == UNAVAILABLE
    assert adapter3.target_call_count == 0

    op3_reply = catalog3.operation(PROJECT_ID, "mail.reply")
    e4 = _code_of(
        lambda: gateway3.execute(
            actor3,
            {
                "capability_request": _v1_request(
                    op3_reply,
                    input_data={
                        "to": SYNTHETIC_RECIPIENT,
                        "subject": "Re: Hi",
                        "body": "Test",
                        "in_reply_to": "msg-000001",
                    },
                )
            },
        )
    )
    assert e4.code == UNAVAILABLE
    assert adapter3.target_call_count == 0


# ================================================================ EFFECT-01-4


def test_effect01_4_dispatch_and_release_revocation_prevents_effects_and_disclosure(tmp_path: Path):
    """EFFECT-01-4: AuthArcanaAuthPort / AuthBackedPolicy revocation immediately denies both
    new dispatch (target_call_count == 0) and result release / recovery with zero disclosure."""
    # 1. Pre-dispatch revocation: zero target calls
    catalog1, auth1, _pol1, adapter1, _sink1, gateway1, actor1 = _build_env(tmp_path / "rev1")
    assert auth1.revoke(PRINCIPAL) is True
    op_create1 = catalog1.operation(PROJECT_ID, "files.create")
    e_disp = _code_of(
        lambda: gateway1.execute(
            actor1,
            {
                "capability_request": _v1_request(
                    op_create1,
                    input_data={"path": "notes/blocked.txt", "content": "nope"},
                    idempotency_key="eff4-rev-dispatch",
                )
            },
        )
    )
    assert e_disp.code in (NOT_FOUND, AUTHZ_DENIED)
    assert adapter1.target_call_count == 0

    # 2. Post-execution revocation denies status release AND idempotent replay with zero disclosure
    catalog2, auth2, _pol2, adapter2, sink2, gateway2, actor2 = _build_env(tmp_path / "rev2")
    op_send2 = catalog2.operation(PROJECT_ID, "mail.send")
    send_cr2 = _v1_request(
        op_send2,
        input_data={"to": SYNTHETIC_RECIPIENT, "subject": "Secret", "body": "Body"},
        idempotency_key="eff4-rev-release",
    )
    out2 = gateway2.execute(actor2, {"capability_request": send_cr2})
    assert out2["state"] == "succeeded"
    assert sink2.dispatch_count == 1

    # Revoke principal via AuthArcanaAuthPort
    assert auth2.revoke(PRINCIPAL) is True

    e_status = _code_of(lambda: gateway2.execute(actor2, {"mode": "status", "invocation_id": out2["invocation_id"]}))
    assert e_status.code in (NOT_FOUND, AUTHZ_DENIED)
    assert "result" not in e_status.details

    e_replay = _code_of(lambda: gateway2.execute(actor2, {"capability_request": send_cr2}))
    assert e_replay.code in (NOT_FOUND, AUTHZ_DENIED)
    assert "result" not in e_replay.details
    assert sink2.dispatch_count == 1

    # 3. Binding epoch bump (update_binding) denies resume of an outcome_unknown invocation
    catalog3, auth3, _pol3, adapter3, _sink3, gateway3, actor3 = _build_env(
        tmp_path / "rev3",
        card_kwargs={"file_idempotency": "reconcile_only", "file_fault": "lose_first_reply"},
    )
    op_create3 = catalog3.operation(PROJECT_ID, "files.create")
    e_unk = _code_of(
        lambda: gateway3.execute(
            actor3,
            {
                "capability_request": _v1_request(
                    op_create3,
                    input_data={"path": "notes/pending.txt", "content": "pending"},
                    idempotency_key="eff4-rev-resume",
                )
            },
        )
    )
    assert e_unk.code == OUTCOME_UNKNOWN
    assert adapter3.file_write_count == 1

    # Rotate binding -> old actor snapshot is no longer valid under AuthBackedPolicy
    auth3.update_binding(PRINCIPAL, bearer=f"tok-rotated-{uuid.uuid4().hex}")
    e_resume = _code_of(lambda: gateway3.execute(actor3, {"mode": "resume", "invocation_id": e_unk.details["invocation_id"]}))
    assert e_resume.code in (NOT_FOUND, AUTHZ_DENIED)
    assert "effects" not in e_resume.details
    assert adapter3.reconcile_call_count == 0
    assert adapter3.file_write_count == 1


def test_effect01_4_wrong_resource_and_wrong_recipient_denials_have_zero_target_calls(tmp_path: Path):
    """EFFECT-01-4: Wrong-resource (traversal, symlink, outside allowed_prefixes) and
    wrong-recipient / bulk messaging attempts fail closed with target_call_count == 0."""
    catalog, _auth, _policy, adapter, sink, gateway, actor = _build_env(tmp_path)
    op_create = catalog.operation(PROJECT_ID, "files.create")
    op_send = catalog.operation(PROJECT_ID, "mail.send")

    # Wrong-resource denials
    outside_target = tmp_path / "outside.txt"
    outside_target.write_text("do-not-touch", encoding="utf-8")
    symlink_dir = adapter.file_root / "notes"
    symlink_dir.mkdir(parents=True, exist_ok=True)
    (symlink_dir / "escape.txt").symlink_to(outside_target)

    for bad_path in (
        "../outside.txt",
        "/etc/passwd",
        "secrets/creds.txt",  # outside allowed_prefixes ("notes/", "reports/")
        "notes/escape.txt",   # symlink inside confined root
        "notes/sub/../x.txt",
    ):
        err = _code_of(
            lambda p=bad_path: gateway.execute(
                actor,
                {
                    "capability_request": _v1_request(
                        op_create,
                        input_data={"path": p, "content": "malicious"},
                    )
                },
            )
        )
        assert err.code == AUTHZ_DENIED, f"expected AUTHZ_DENIED for {bad_path!r}, got {err.code}"
    assert adapter.file_write_count == 0
    assert outside_target.read_text(encoding="utf-8") == "do-not-touch"

    # Wrong-recipient and bulk messaging denials
    for bad_to, expected_codes in (
        ("real.user@gmail.com", (AUTHZ_DENIED,)),
        (OTHER_SYNTHETIC, (AUTHZ_DENIED,)),  # synthetic domain, but NOT in allowlist
        (f"{SYNTHETIC_RECIPIENT},{OTHER_SYNTHETIC}", (INVALID_ARGUMENTS, AUTHZ_DENIED)),
        (f"{SYNTHETIC_RECIPIENT}; {OTHER_SYNTHETIC}", (INVALID_ARGUMENTS, AUTHZ_DENIED)),
        (f"<{SYNTHETIC_RECIPIENT}>", (INVALID_ARGUMENTS, AUTHZ_DENIED)),
    ):
        err = _code_of(
            lambda t=bad_to: gateway.execute(
                actor,
                {
                    "capability_request": _v1_request(
                        op_send,
                        input_data={"to": t, "subject": "Test", "body": "Blocked"},
                    )
                },
            )
        )
        assert err.code in expected_codes, f"unexpected code {err.code} for recipient {bad_to!r}"
    assert sink.dispatch_count == 0
    assert adapter.target_call_count == 0


def test_effect01_4_distinguishes_sent_copy_accepted_and_delivered_evidence(tmp_path: Path):
    """EFFECT-01-4: Mail evidence explicitly distinguishes sent_copy, accepted, and delivered."""
    # Stage 1: sent_copy only (provider has NOT accepted yet)
    sink_unaccepted = SyntheticMailSink(accept_on_send=False, confirm_delivery_on_send=False)
    catalog1, _a1, _p1, _ad1, _s1, gateway1, actor1 = _build_env(tmp_path / "ev1", mail_sink=sink_unaccepted)
    op_send1 = catalog1.operation(PROJECT_ID, "mail.send")
    out1 = gateway1.execute(
        actor1,
        {
            "capability_request": _v1_request(
                op_send1,
                input_data={"to": SYNTHETIC_RECIPIENT, "subject": "Stage 1", "body": "Sent copy only"},
                idempotency_key="eff4-ev-stage1",
            )
        },
    )
    ev1 = out1["result"]["evidence"]
    assert ev1["sent_copy"]["recorded"] is True
    assert ev1["sent_copy"]["sha256"].startswith("sha256:")
    assert ev1["accepted"]["confirmed"] is False
    assert ev1["accepted"]["acceptance_id"] is None
    assert ev1["delivered"]["confirmed"] is False
    assert ev1["delivered"]["status"] == "not_confirmed"

    # Cannot confirm delivery before acceptance
    with pytest.raises(ValueError):
        sink_unaccepted.confirm_delivery(out1["result"]["message_id"])

    # Confirming acceptance transitions accepted without fabricating delivery
    after_accept = sink_unaccepted.confirm_acceptance(out1["result"]["message_id"])
    assert after_accept["evidence"]["sent_copy"]["recorded"] is True
    assert after_accept["evidence"]["accepted"]["confirmed"] is True
    assert after_accept["evidence"]["accepted"]["acceptance_id"] is not None
    assert after_accept["evidence"]["delivered"]["confirmed"] is False
    assert after_accept["evidence"]["delivered"]["status"] == "not_confirmed"

    # Stage 2: default sink -> sent_copy + accepted, but NOT delivered
    sink_accepted = SyntheticMailSink(accept_on_send=True, confirm_delivery_on_send=False)
    catalog2, _a2, _p2, _ad2, _s2, gateway2, actor2 = _build_env(tmp_path / "ev2", mail_sink=sink_accepted)
    op_send2 = catalog2.operation(PROJECT_ID, "mail.send")
    out2 = gateway2.execute(
        actor2,
        {
            "capability_request": _v1_request(
                op_send2,
                input_data={"to": SYNTHETIC_RECIPIENT, "subject": "Stage 2", "body": "Accepted only"},
                idempotency_key="eff4-ev-stage2",
            )
        },
    )
    ev2 = out2["result"]["evidence"]
    assert ev2["sent_copy"]["recorded"] is True
    assert ev2["accepted"]["confirmed"] is True
    assert ev2["accepted"]["acceptance_id"] == f"acc-{out2['result']['message_id']}"
    assert ev2["delivered"]["confirmed"] is False
    assert ev2["delivered"]["status"] == "not_confirmed"

    # Stage 3: explicit delivery confirmation updates delivered distinctly
    after_delivery = sink_accepted.confirm_delivery(out2["result"]["message_id"])
    assert after_delivery["evidence"]["sent_copy"]["recorded"] is True
    assert after_delivery["evidence"]["accepted"]["confirmed"] is True
    assert after_delivery["evidence"]["delivered"]["confirmed"] is True
    assert after_delivery["evidence"]["delivered"]["status"] == "delivered"
