"""EFFECT-01 reproducible qualification harness over served 3-tool MCP (EFFECT-01-1..4).

Qualifies all four frozen C137 EFFECT-01 criteria end-to-end through the served Streamable HTTP
MCP gateway (``custodium.search``, ``custodium.describe``, ``custodium.execute``) backed by
``ScopedEffectAdapter`` and ``AuthArcanaAuthPort`` (zero external credentials required):

- **EFFECT-01-1:** Registered admitted scoped ``file.create`` / ``file.update`` and explicit
  ``mail.mark_read`` / ``mail.draft`` / ``mail.send`` / ``mail.reply`` operations with persisted
  original intent, binding fingerprint/epoch, and effect identity (``call_key``) verified BEFORE
  dispatch in both the Gateway durable ledger and the adapter's durable ``state_path``.
- **EFFECT-01-2:** Bounded confined file create/update (size cap, optimistic revision, exact
  path/revision/sha256 verification) and synthetic RFC 2606 ``.invalid`` mail
  ``mark_read`` / ``draft`` / ``send`` / ``reply`` with exact resource/message/draft identity &
  digest verification, ``mode="status"`` readback, and idempotent replay (zero real bulk
  messaging).
- **EFFECT-01-3:** Interrupted/lost-response recovery across full cold server + adapter restart
  (reloading SQLite catalog and ``ScopedEffectAdapter(state_path=..., mail_sink=None)``)
  reconciling all effect modes without duplicate dispatch; unreconciled ``drop_before_apply``
  preserving ``OUTCOME_UNKNOWN`` without re-dispatch; ``IDEMPOTENCY_CONFLICT`` on changed intent;
  ``UNAVAILABLE`` fail-closed on unsupported idempotency or provider guarantees.
- **EFFECT-01-4:** Dispatch revocation, post-effect release revocation, and binding epoch rotation
  via ``AuthArcanaAuthPort`` / ``AuthBackedPolicy`` plus missing-scope and wrong-resource /
  wrong-recipient / bulk / cross-principal denials (``target_call_count == 0``); distinct
  ``draft_saved`` (non-sent), ``sent_copy``, ``accepted``, and ``delivered`` evidence stages.

Honest boundary accounting:
- All mail effects use the confined ``SyntheticMailSink`` with RFC 2606 ``.invalid`` recipients;
  external SMTP/Gmail delivery is explicitly marked ``NOT_MEASURED``.
- ``ScopedEffectAdapter`` is bound directly in the served ``create_app`` MCP server; deployed
  ``custodium.cli`` wiring is tracked separately as ``NOT_MEASURED`` until integrated.
- Never reads, accepts, logs, or emits secrets or bearer tokens in any receipt.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import socket
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from . import PROFILE, TOOL_NAMES, __version__
from .adapters_effect import (
    EFFECT_ADAPTER_KIND,
    EffectMode,
    ScopedEffectAdapter,
    SyntheticMailSink,
    file_effect_input_schema,
    file_effect_output_schema,
    mail_draft_input_schema,
    mail_draft_output_schema,
    mail_effect_input_schema,
    mail_effect_output_schema,
    mail_mark_read_input_schema,
    mail_mark_read_output_schema,
)
from .auth_arcana_port import AuthArcanaAuthPort
from .catalog import Catalog
from .errors import (
    AUTHZ_DENIED,
    IDEMPOTENCY_CONFLICT,
    INVALID_ARGUMENTS,
    NOT_FOUND,
    OUTCOME_UNKNOWN,
    STALE_CONTRACT,
    UNAVAILABLE,
    CustodiumError,
)
from .gateway import Gateway
from .ports import CallContext, FilePolicy, MemorySecrets
from .server import create_app


QUAL_RECEIPT_SCHEMA = "custodium.effect01-qualification-receipt/1"
NOT_MEASURED = "NOT_MEASURED"

PROJECT_ID = "effect-qual-workspace"
NAMESPACE = "arcana"
ACTOR_ID = "alice"
PRINCIPAL = f"{NAMESPACE}/{ACTOR_ID}"
SYNTHETIC_RECIPIENT = "inbox-alpha@synthetic.invalid"
OTHER_SYNTHETIC = "inbox-beta@synthetic.invalid"
EFFECT_SCOPES: tuple[str, ...] = ("effect.file:write", "effect.mail:write")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _ServedMcpContext:
    """Ephemeral loopback uvicorn server hosting ``custodium.server.create_app``."""

    def __init__(self, gateway: Gateway, auth: AuthArcanaAuthPort) -> None:
        self.port = _free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._app = create_app(gateway, auth)
        self._server: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None

    def __enter__(self) -> "_ServedMcpContext":
        cfg = uvicorn.Config(self._app, host="127.0.0.1", port=self.port, log_level="error")
        self._server = uvicorn.Server(cfg)
        self._thread = threading.Thread(target=self._server.run, daemon=True)
        self._thread.start()
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            try:
                r = httpx.get(f"{self.base_url}/health", timeout=0.5)
                if r.status_code == 200:
                    return self
            except Exception:
                pass
            time.sleep(0.05)
        raise RuntimeError("timed out waiting for served Custodium MCP server")

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=5.0)


def _parse_mcp_result(res: Any) -> tuple[bool, dict[str, Any]]:
    """Decode FastMCP CallToolResult into (is_error, parsed_json)."""
    texts = [getattr(c, "text", "") for c in (res.content or []) if hasattr(c, "text")]
    raw = "".join(texts).strip()
    if not raw:
        return bool(res.isError), {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        idx = raw.find("{")
        if idx != -1:
            parsed = json.loads(raw[idx:])
        else:
            parsed = {"raw": raw}
    return bool(res.isError), parsed


def _v1_request(
    op: dict[str, Any],
    *,
    input_data: dict[str, Any],
    idempotency_key: str | None = None,
) -> dict[str, Any]:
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
            "purpose": "effect-01 qualification",
        },
        "input": input_data,
        "mandate_ref": None,
    }
    if idempotency_key is not None:
        req["idempotency_key"] = idempotency_key
    return req


def _repo_head() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=str(Path(__file__).resolve().parent.parent),
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        return out or "unknown"
    except Exception:
        return "unknown"


def build_effect_project_card(
    *,
    project_id: str = PROJECT_ID,
    file_idempotency: str = "reconcile_only",
    mail_send_idempotency: str = "target_key",
    mail_reply_idempotency: str = "reconcile_only",
    mail_draft_idempotency: str = "reconcile_only",
    mail_mark_read_idempotency: str = "reconcile_only",
    file_fault: str | None = None,
    mail_send_fault: str | None = None,
    mail_reply_fault: str | None = None,
    mail_draft_fault: str | None = None,
    mail_mark_read_fault: str | None = None,
    allowed_prefixes: list[str] | None = None,
    allowed_recipients: list[str] | None = None,
    allowed_message_ids: list[str] | None = None,
    file_max_bytes: int = 1024,
    mail_max_bytes: int = 1024,
    required_guarantees: list[str] | None = None,
    file_required_scope: str | None = "effect.file:write",
    mail_required_scope: str | None = "effect.mail:write",
) -> dict[str, Any]:
    """Build the canonical EFFECT-01 Custodium project card registering all 6 scoped effect modes."""
    auth_block = {
        "header": "Authorization",
        "identity_field": "name",
        "callers": {
            PRINCIPAL: {
                "secret_ref": "synthetic-alice-effect-binding",
                "identity": ACTOR_ID,
                "epoch": 1,
            }
        },
    }

    def _cfg(
        mode: EffectMode,
        *,
        fault: str | None = None,
        max_bytes: int | None = 1024,
        prefixes: list[str] | None = None,
        recipients: list[str] | None = None,
        message_ids: list[str] | None = None,
        req_scope: str | None = None,
    ) -> dict[str, Any]:
        c: dict[str, Any] = {"mode": mode.value, "auth": auth_block}
        if max_bytes is not None:
            c["max_bytes"] = max_bytes
        if fault is not None:
            c["fault"] = fault
        if prefixes is not None:
            c["allowed_prefixes"] = prefixes
        if recipients is not None:
            c["allowed_recipients"] = recipients
        if message_ids is not None:
            c["allowed_message_ids"] = message_ids
        if required_guarantees is not None:
            c["required_guarantees"] = list(required_guarantees)
        if req_scope is not None:
            c["required_scope"] = req_scope
        return c

    return {
        "project_id": project_id,
        "namespace": NAMESPACE,
        "title": "Scoped File & Synthetic Mail Effects (EFFECT-01)",
        "operations": [
            {
                "operation_id": "files.create",
                "version": "1",
                "doc": {
                    "title": "Create scoped file",
                    "purpose": "Create a bounded file under the confined root",
                },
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
                            req_scope=file_required_scope,
                        ),
                    },
                },
            },
            {
                "operation_id": "files.update",
                "version": "1",
                "doc": {
                    "title": "Update scoped file",
                    "purpose": "Update a bounded file under the confined root with optimistic revision",
                },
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
                            req_scope=file_required_scope,
                        ),
                    },
                },
            },
            {
                "operation_id": "mail.mark_read",
                "version": "1",
                "doc": {
                    "title": "Mark synthetic mail read",
                    "purpose": "Explicitly mark an admitted synthetic mailbox message as read",
                },
                "exec": {
                    "risk_class": "write_reversible",
                    "idempotency": mail_mark_read_idempotency,
                    "direct_call": True,
                    "input_schema": mail_mark_read_input_schema(),
                    "output_schema": mail_mark_read_output_schema(),
                    "adapter": {
                        "kind": EFFECT_ADAPTER_KIND,
                        "config": _cfg(
                            EffectMode.MAIL_MARK_READ,
                            fault=mail_mark_read_fault,
                            max_bytes=None,
                            recipients=allowed_recipients,
                            message_ids=allowed_message_ids,
                            req_scope=mail_required_scope,
                        ),
                    },
                },
            },
            {
                "operation_id": "mail.draft",
                "version": "1",
                "doc": {
                    "title": "Draft synthetic mail",
                    "purpose": "Create a bounded synthetic mail draft without sending it",
                },
                "exec": {
                    "risk_class": "write_reversible",
                    "idempotency": mail_draft_idempotency,
                    "direct_call": True,
                    "input_schema": mail_draft_input_schema(allow_reply=True),
                    "output_schema": mail_draft_output_schema(),
                    "adapter": {
                        "kind": EFFECT_ADAPTER_KIND,
                        "config": _cfg(
                            EffectMode.MAIL_DRAFT,
                            fault=mail_draft_fault,
                            max_bytes=mail_max_bytes,
                            recipients=allowed_recipients,
                            req_scope=mail_required_scope,
                        ),
                    },
                },
            },
            {
                "operation_id": "mail.send",
                "version": "1",
                "doc": {
                    "title": "Send synthetic mail",
                    "purpose": "Send a bounded single-recipient message to an admitted .invalid mailbox",
                },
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
                            req_scope=mail_required_scope,
                        ),
                    },
                },
            },
            {
                "operation_id": "mail.reply",
                "version": "1",
                "doc": {
                    "title": "Reply to synthetic mail",
                    "purpose": "Reply within an admitted synthetic recipient thread",
                },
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
                            req_scope=mail_required_scope,
                        ),
                    },
                },
            },
        ],
    }


def _make_gateway_env(
    root: Path,
    *,
    card_kwargs: dict[str, Any] | None = None,
    adapter_kwargs: dict[str, Any] | None = None,
    scopes: tuple[str, ...] = EFFECT_SCOPES,
    bearer: str | None = None,
) -> tuple[Catalog, AuthArcanaAuthPort, ScopedEffectAdapter, Gateway, str]:
    root.mkdir(parents=True, exist_ok=True)
    catalog = Catalog(root / "catalog.db")
    card = build_effect_project_card(
        allowed_prefixes=["notes/", "reports/"],
        allowed_recipients=[SYNTHETIC_RECIPIENT],
        **(card_kwargs or {}),
    )
    catalog.register_project(card)

    auth = AuthArcanaAuthPort(default_namespace=NAMESPACE)
    tok = bearer or f"eff-qual-tok-{uuid.uuid4().hex}"
    auth.register_binding(
        tok,
        actor_id=ACTOR_ID,
        namespace=NAMESPACE,
        expected_identity=ACTOR_ID,
        scopes=scopes,
    )

    base_policy = FilePolicy(
        actors={
            PRINCIPAL: {
                "projects": {PROJECT_ID: ["read", "write_reversible", "write_irreversible"]},
                "programs": ["*"],
            }
        }
    )
    policy = auth.wrap_policy(base_policy)

    akw: dict[str, Any] = {
        "file_root": root / "confined_files",
        "state_path": root / "effect_state.json",
        "max_file_bytes": 1024,
        "allowed_file_prefixes": ("notes/", "reports/"),
        "allowed_recipients": (SYNTHETIC_RECIPIENT,),
    }
    akw.update(adapter_kwargs or {})
    adapter = ScopedEffectAdapter(**akw)

    secrets = MemorySecrets({"synthetic-alice-effect-binding": "synthetic-unused-credential"})
    gateway = Gateway(catalog, policy, secrets, {EFFECT_ADAPTER_KIND: adapter})
    return catalog, auth, adapter, gateway, tok


async def _mcp_call(
    base_url: str,
    bearer: str,
    tool_name: str,
    arguments: dict[str, Any],
) -> tuple[bool, dict[str, Any]]:
    async with httpx.AsyncClient(headers={"Authorization": f"Bearer {bearer}"}, timeout=15.0) as client:
        async with streamable_http_client(f"{base_url}/mcp", http_client=client) as (read, write, _):
            async with ClientSession(read, write) as session:
                await session.initialize()
                res = await session.call_tool(tool_name, arguments)
                return _parse_mcp_result(res)


async def _qualify_served_mcp_and_effect01_1_and_2(base_dir: Path) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Run served MCP surface check + EFFECT-01-1 (all 6 modes pre-dispatch persistence) + EFFECT-01-2."""
    # --- Part A: EFFECT-01-1 (all 6 modes with pre-dispatch ledger & durable state observation) ---
    catalog1, auth1, adapter1, gateway1, tok1 = _make_gateway_env(base_dir / "c1")
    adapter1.mail_sink.seed_message(
        recipient=SYNTHETIC_RECIPIENT,
        subject="Inbox Seed 1",
        body="Unread message for EFFECT-01-1",
        message_id="inb-e1-001",
        is_read=False,
        owner_principal=PRINCIPAL,
    )
    adapter1._save_state()

    pre_dispatch_snapshots: list[dict[str, Any]] = []

    class _ObservingAdapter:
        def invoke(self, op: dict, args: dict, ctx: CallContext) -> Any:
            inv = catalog1.ledger_get(ctx.invocation_id)
            assert inv is not None
            pre_dispatch_snapshots.append(
                {
                    "operation_id": op["operation_id"],
                    "ledger_state": inv["state"],
                    "request_digest": inv["request_digest"],
                    "step_count": len(inv["steps"]),
                    "step_state": inv["steps"][0]["state"],
                    "step_call_key": inv["steps"][0]["call_key"],
                    "ctx_call_key": ctx.call_key,
                    "binding_fingerprint_len": len(inv["steps"][0]["_binding"]),
                    "step_args_digest": inv["steps"][0]["args_digest"],
                    "target_calls_before_apply": adapter1.target_call_count,
                }
            )
            return adapter1.invoke(op, args, ctx)

        def reconcile(self, op: dict, args: dict, ctx: CallContext) -> tuple[bool, Any]:
            return adapter1.reconcile(op, args, ctx)

    gateway1.adapters[EFFECT_ADAPTER_KIND] = _ObservingAdapter()

    with _ServedMcpContext(gateway1, auth1) as srv1:
        health_resp = httpx.get(f"{srv1.base_url}/health", timeout=5.0)
        assert health_resp.status_code == 200
        health_json = health_resp.json()
        assert health_json["profile"] == PROFILE
        assert health_json["tools"] == list(TOOL_NAMES)

        unauth_resp = httpx.post(
            f"{srv1.base_url}/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            timeout=5.0,
        )
        assert unauth_resp.status_code == 401

        async with httpx.AsyncClient(headers={"Authorization": f"Bearer {tok1}"}, timeout=15.0) as client:
            async with streamable_http_client(f"{srv1.base_url}/mcp", http_client=client) as (read, write, _):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    tools_res = await session.list_tools()
                    tool_names = sorted(t.name for t in tools_res.tools)
                    assert tool_names == sorted(TOOL_NAMES)

                    # Search & describe all 6 registered operations over /mcp
                    err_s, search_out = _parse_mcp_result(
                        await session.call_tool(
                            "custodium.search",
                            {"query": "files mail", "kinds": ["operation"], "project_ids": [PROJECT_ID], "limit": 16},
                        )
                    )
                    assert not err_s
                    found_ids = sorted(c["id"] for c in search_out["discovery"]["candidates"])
                    expected_ids = sorted(
                        f"{PROJECT_ID}:{oid}"
                        for oid in ("files.create", "files.update", "mail.mark_read", "mail.draft", "mail.send", "mail.reply")
                    )
                    assert found_ids == expected_ids

                    described_digests: dict[str, str] = {}
                    for cid in expected_ids:
                        err_d, desc_out = _parse_mcp_result(
                            await session.call_tool(
                                "custodium.describe",
                                {"id": cid, "sections": ["summary", "input", "output", "effects", "errors"]},
                            )
                        )
                        assert not err_d
                        described_digests[cid] = desc_out["object"]["contract_digest"]

                    # Execute all 6 modes over /mcp to prove pre-dispatch intent persistence
                    op_create = catalog1.operation(PROJECT_ID, "files.create")
                    op_update = catalog1.operation(PROJECT_ID, "files.update")
                    op_mark = catalog1.operation(PROJECT_ID, "mail.mark_read")
                    op_draft = catalog1.operation(PROJECT_ID, "mail.draft")
                    op_send = catalog1.operation(PROJECT_ID, "mail.send")
                    op_reply = catalog1.operation(PROJECT_ID, "mail.reply")

                    e, r_c = _parse_mcp_result(
                        await session.call_tool(
                            "custodium.execute",
                            {
                                "capability_request": _v1_request(
                                    op_create,
                                    input_data={"path": "notes/e1-plan.txt", "content": "e1-v1"},
                                    idempotency_key="qual-e1-create",
                                )
                            },
                        )
                    )
                    assert not e and r_c["state"] == "succeeded"

                    e, r_u = _parse_mcp_result(
                        await session.call_tool(
                            "custodium.execute",
                            {
                                "capability_request": _v1_request(
                                    op_update,
                                    input_data={"path": "notes/e1-plan.txt", "content": "e1-v2", "expected_revision": 1},
                                    idempotency_key="qual-e1-update",
                                )
                            },
                        )
                    )
                    assert not e and r_u["state"] == "succeeded"

                    e, r_m = _parse_mcp_result(
                        await session.call_tool(
                            "custodium.execute",
                            {
                                "capability_request": _v1_request(
                                    op_mark,
                                    input_data={"message_id": "inb-e1-001", "expected_read": False},
                                    idempotency_key="qual-e1-mark",
                                )
                            },
                        )
                    )
                    assert not e and r_m["state"] == "succeeded"

                    e, r_dr = _parse_mcp_result(
                        await session.call_tool(
                            "custodium.execute",
                            {
                                "capability_request": _v1_request(
                                    op_draft,
                                    input_data={"to": SYNTHETIC_RECIPIENT, "subject": "E1 Draft", "body": "Draft text"},
                                    idempotency_key="qual-e1-draft",
                                )
                            },
                        )
                    )
                    assert not e and r_dr["state"] == "succeeded"

                    e, r_sn = _parse_mcp_result(
                        await session.call_tool(
                            "custodium.execute",
                            {
                                "capability_request": _v1_request(
                                    op_send,
                                    input_data={"to": SYNTHETIC_RECIPIENT, "subject": "E1 Send", "body": "Send text"},
                                    idempotency_key="qual-e1-send",
                                )
                            },
                        )
                    )
                    assert not e and r_sn["state"] == "succeeded"

                    e, r_rp = _parse_mcp_result(
                        await session.call_tool(
                            "custodium.execute",
                            {
                                "capability_request": _v1_request(
                                    op_reply,
                                    input_data={
                                        "to": SYNTHETIC_RECIPIENT,
                                        "subject": "Re: E1 Send",
                                        "body": "Reply text",
                                        "in_reply_to": r_sn["result"]["message_id"],
                                    },
                                    idempotency_key="qual-e1-reply",
                                )
                            },
                        )
                    )
                    assert not e and r_rp["state"] == "succeeded"

    assert [s["operation_id"] for s in pre_dispatch_snapshots] == [
        "files.create",
        "files.update",
        "mail.mark_read",
        "mail.draft",
        "mail.send",
        "mail.reply",
    ]
    for idx, snap in enumerate(pre_dispatch_snapshots):
        assert snap["ledger_state"] == "running"
        assert snap["request_digest"].startswith("sha256:")
        assert snap["step_count"] == 1
        assert snap["step_state"] == "dispatched"
        assert snap["step_call_key"] == snap["ctx_call_key"]
        assert snap["binding_fingerprint_len"] == 64
        assert snap["step_args_digest"].startswith("sha256:")
        assert snap["target_calls_before_apply"] == idx
        rec_intent = adapter1.get_recorded_intent(snap["ctx_call_key"])
        assert rec_intent is not None
        assert rec_intent["status"] == "applied"
        assert rec_intent["binding_epoch"] == 1
        assert isinstance(rec_intent["binding_digest"], str) and len(rec_intent["binding_digest"]) == 64

    state_file_json = json.loads((base_dir / "c1" / "effect_state.json").read_text(encoding="utf-8"))
    assert len(state_file_json["intents"]) == 6

    served_mcp_summary = {
        "health_status": health_resp.status_code,
        "unauthenticated_status": unauth_resp.status_code,
        "tools": tool_names,
        "registered_operations": found_ids,
        "contract_digests": described_digests,
    }
    effect01_1_summary = {
        "verdict": "PASS",
        "modes_verified": [s["operation_id"] for s in pre_dispatch_snapshots],
        "pre_dispatch_ledger_verified_count": len(pre_dispatch_snapshots),
        "durable_state_intents_persisted": len(state_file_json["intents"]),
        "all_bindings_64_hex": all(s["binding_fingerprint_len"] == 64 for s in pre_dispatch_snapshots),
        "all_call_keys_matched": all(s["step_call_key"] == s["ctx_call_key"] for s in pre_dispatch_snapshots),
    }

    # --- Part B: EFFECT-01-2 (bounded file + synthetic mail identity & verification) ---
    catalog2, auth2, adapter2, gateway2, tok2 = _make_gateway_env(base_dir / "c2")
    adapter2.mail_sink.seed_message(
        recipient=SYNTHETIC_RECIPIENT,
        subject="Qualification Unread",
        body="Mark me read explicitly",
        message_id="inb-qual-001",
        is_read=False,
        owner_principal=PRINCIPAL,
    )
    adapter2._save_state()

    with _ServedMcpContext(gateway2, auth2) as srv2:
        async with httpx.AsyncClient(headers={"Authorization": f"Bearer {tok2}"}, timeout=15.0) as client:
            async with streamable_http_client(f"{srv2.base_url}/mcp", http_client=client) as (read, write, _):
                async with ClientSession(read, write) as session:
                    await session.initialize()

                    op_fc = catalog2.operation(PROJECT_ID, "files.create")
                    op_fu = catalog2.operation(PROJECT_ID, "files.update")
                    op_mr = catalog2.operation(PROJECT_ID, "mail.mark_read")
                    op_dr = catalog2.operation(PROJECT_ID, "mail.draft")
                    op_ms = catalog2.operation(PROJECT_ID, "mail.send")
                    op_mp = catalog2.operation(PROJECT_ID, "mail.reply")

                    # 1. File create + update + stale revision + oversize cap
                    body_v1 = "bounded qualification artifact v1\n"
                    e, fc_out = _parse_mcp_result(
                        await session.call_tool(
                            "custodium.execute",
                            {
                                "capability_request": _v1_request(
                                    op_fc,
                                    input_data={"path": "reports/qual.txt", "content": body_v1},
                                    idempotency_key="qual-e2-fc",
                                )
                            },
                        )
                    )
                    assert not e and fc_out["state"] == "succeeded"
                    sha_v1 = "sha256:" + hashlib.sha256(body_v1.encode("utf-8")).hexdigest()
                    assert fc_out["result"]["sha256"] == sha_v1
                    assert fc_out["result"]["revision"] == 1
                    assert adapter2.verify_file("reports/qual.txt")["sha256"] == sha_v1

                    body_v2 = "bounded qualification artifact v2\n"
                    e, fu_out = _parse_mcp_result(
                        await session.call_tool(
                            "custodium.execute",
                            {
                                "capability_request": _v1_request(
                                    op_fu,
                                    input_data={"path": "reports/qual.txt", "content": body_v2, "expected_revision": 1},
                                    idempotency_key="qual-e2-fu",
                                )
                            },
                        )
                    )
                    assert not e and fu_out["state"] == "succeeded"
                    sha_v2 = "sha256:" + hashlib.sha256(body_v2.encode("utf-8")).hexdigest()
                    assert fu_out["result"]["revision"] == 2
                    assert fu_out["result"]["sha256"] == sha_v2
                    assert adapter2.verify_file("reports/qual.txt")["revision"] == 2
                    assert (adapter2.file_root / "reports/qual.txt").read_text(encoding="utf-8") == body_v2

                    writes_before = adapter2.file_write_count
                    e, stale_out = _parse_mcp_result(
                        await session.call_tool(
                            "custodium.execute",
                            {
                                "capability_request": _v1_request(
                                    op_fu,
                                    input_data={"path": "reports/qual.txt", "content": "stale", "expected_revision": 1},
                                    idempotency_key="qual-e2-stale",
                                )
                            },
                        )
                    )
                    assert e and stale_out["error"]["code"] == STALE_CONTRACT

                    e, big_out = _parse_mcp_result(
                        await session.call_tool(
                            "custodium.execute",
                            {
                                "capability_request": _v1_request(
                                    op_fc,
                                    input_data={"path": "reports/too-big.txt", "content": "z" * 2048},
                                    idempotency_key="qual-e2-big",
                                )
                            },
                        )
                    )
                    assert e and big_out["error"]["code"] == INVALID_ARGUMENTS
                    assert adapter2.file_write_count == writes_before
                    assert not (adapter2.file_root / "reports/too-big.txt").exists()

                    # 2. Explicit mail.mark_read + stale expected_read
                    e, mr_out = _parse_mcp_result(
                        await session.call_tool(
                            "custodium.execute",
                            {
                                "capability_request": _v1_request(
                                    op_mr,
                                    input_data={"message_id": "inb-qual-001", "expected_read": False},
                                    idempotency_key="qual-e2-mr",
                                )
                            },
                        )
                    )
                    assert not e and mr_out["state"] == "succeeded"
                    assert mr_out["result"]["previous_read"] is False
                    assert mr_out["result"]["read"] is True
                    assert mr_out["result"]["state_revision"] == 2
                    assert adapter2.verify_mail_message("inb-qual-001")["is_read"] is True

                    e, mr_stale = _parse_mcp_result(
                        await session.call_tool(
                            "custodium.execute",
                            {
                                "capability_request": _v1_request(
                                    op_mr,
                                    input_data={"message_id": "inb-qual-001", "expected_read": False},
                                    idempotency_key="qual-e2-mr-stale",
                                )
                            },
                        )
                    )
                    assert e and mr_stale["error"]["code"] == STALE_CONTRACT
                    assert adapter2.mail_mark_read_count == 1

                    # 3. Explicit mail.draft (standalone + reply-draft, never sent)
                    e, dr_out = _parse_mcp_result(
                        await session.call_tool(
                            "custodium.execute",
                            {
                                "capability_request": _v1_request(
                                    op_dr,
                                    input_data={
                                        "to": SYNTHETIC_RECIPIENT,
                                        "subject": "Draft Review",
                                        "body": "Bounded synthetic draft",
                                        "in_reply_to": "inb-qual-001",
                                    },
                                    idempotency_key="qual-e2-dr",
                                )
                            },
                        )
                    )
                    assert not e and dr_out["state"] == "succeeded"
                    dr_res = dr_out["result"]
                    assert dr_res["resource_kind"] == "mail_draft"
                    assert dr_res["state"] == "draft"
                    assert dr_res["evidence"]["draft_saved"]["recorded"] is True
                    assert dr_res["evidence"]["sent_copy"]["recorded"] is False
                    assert dr_res["evidence"]["accepted"]["confirmed"] is False
                    assert dr_res["evidence"]["delivered"]["status"] == "not_sent"
                    assert adapter2.mail_sink.send_count == 0
                    assert adapter2.verify_mail_draft(dr_res["draft_id"])["state"] == "draft"

                    # 4. Synthetic mail.send + mail.reply + status + idempotent replay
                    e, ms_out = _parse_mcp_result(
                        await session.call_tool(
                            "custodium.execute",
                            {
                                "capability_request": _v1_request(
                                    op_ms,
                                    input_data={
                                        "to": SYNTHETIC_RECIPIENT,
                                        "subject": "Qual Notice",
                                        "body": "Synthetic notice body",
                                    },
                                    idempotency_key="qual-e2-ms",
                                )
                            },
                        )
                    )
                    assert not e and ms_out["state"] == "succeeded"
                    ms_res = ms_out["result"]
                    assert ms_res["recipient"] == SYNTHETIC_RECIPIENT
                    assert ms_res["body_sha256"] == "sha256:" + hashlib.sha256(b"Synthetic notice body").hexdigest()
                    assert adapter2.verify_mail_message(ms_res["message_id"])["body_sha256"] == ms_res["body_sha256"]

                    reply_cr = _v1_request(
                        op_mp,
                        input_data={
                            "to": SYNTHETIC_RECIPIENT,
                            "subject": "Re: Qual Notice",
                            "body": "Synthetic reply body",
                            "in_reply_to": ms_res["message_id"],
                        },
                        idempotency_key="qual-e2-mp",
                    )
                    e, mp_out = _parse_mcp_result(
                        await session.call_tool("custodium.execute", {"capability_request": reply_cr})
                    )
                    assert not e and mp_out["state"] == "succeeded"
                    mp_res = mp_out["result"]
                    assert mp_res["thread_id"] == ms_res["thread_id"]
                    assert mp_res["in_reply_to"] == ms_res["message_id"]

                    # Status verification & idempotent replay over /mcp (zero extra dispatch)
                    calls_after_reply = adapter2.target_call_count
                    e, st_out = _parse_mcp_result(
                        await session.call_tool(
                            "custodium.execute",
                            {"mode": "status", "invocation_id": mp_out["invocation_id"]},
                        )
                    )
                    assert not e and st_out["state"] == "succeeded" and st_out["result"] == mp_res

                    e, rep_out = _parse_mcp_result(
                        await session.call_tool("custodium.execute", {"capability_request": reply_cr})
                    )
                    assert not e and rep_out["replayed"] is True and rep_out["result"] == mp_res
                    assert adapter2.target_call_count == calls_after_reply

    effect01_2_summary = {
        "verdict": "PASS",
        "file_create_and_update": {
            "path": "reports/qual.txt",
            "final_revision": 2,
            "final_sha256": sha_v2,
            "stale_revision_code": STALE_CONTRACT,
            "oversize_code": INVALID_ARGUMENTS,
        },
        "mail_mark_read": {
            "message_id": "inb-qual-001",
            "previous_read": False,
            "read": True,
            "state_revision": 2,
            "state_sha256": mr_out["result"]["state_sha256"],
            "stale_expected_read_code": STALE_CONTRACT,
        },
        "mail_draft": {
            "draft_id": dr_res["draft_id"],
            "state": dr_res["state"],
            "in_reply_to": dr_res["in_reply_to"],
            "sent_copy_recorded": dr_res["evidence"]["sent_copy"]["recorded"],
            "delivered_status": dr_res["evidence"]["delivered"]["status"],
        },
        "mail_send_and_reply": {
            "recipient": SYNTHETIC_RECIPIENT,
            "send_message_id": ms_res["message_id"],
            "reply_message_id": mp_res["message_id"],
            "thread_id": mp_res["thread_id"],
            "status_and_replay_verified": True,
            "send_count": adapter2.mail_sink.send_count,
            "bulk_messaging_sent": False,
        },
    }
    return served_mcp_summary, effect01_1_summary, effect01_2_summary


async def _qualify_effect01_3(base_dir: Path) -> dict[str, Any]:
    """EFFECT-01-3: Lost-response + cold restart recovery, drop_before_apply UNKNOWN, conflict, UNAVAILABLE."""
    # 1. Cold server + adapter restart recovery across all 5 faulted effect paths
    c3_dir = base_dir / "c3_restart"
    catalog_a, auth_a, adapter_a, gateway_a, tok_a = _make_gateway_env(
        c3_dir,
        card_kwargs={
            "file_idempotency": "reconcile_only",
            "file_fault": "lose_first_reply",
            "mail_send_idempotency": "target_key",
            "mail_send_fault": "lose_first_reply",
            "mail_reply_idempotency": "reconcile_only",
            "mail_reply_fault": "lose_first_reply",
            "mail_draft_idempotency": "reconcile_only",
            "mail_draft_fault": "lose_first_reply",
            "mail_mark_read_idempotency": "reconcile_only",
            "mail_mark_read_fault": "lose_first_reply",
        },
    )
    adapter_a.mail_sink.seed_message(
        recipient=SYNTHETIC_RECIPIENT,
        subject="Parent For Reply",
        body="Seeded parent message",
        message_id="inb-c3-parent",
        is_read=False,
        owner_principal=PRINCIPAL,
    )
    adapter_a._save_state()

    unknown_inv_ids: dict[str, str] = {}
    with _ServedMcpContext(gateway_a, auth_a) as srv_a:
        async with httpx.AsyncClient(headers={"Authorization": f"Bearer {tok_a}"}, timeout=15.0) as client:
            async with streamable_http_client(f"{srv_a.base_url}/mcp", http_client=client) as (read, write, _):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    cases = [
                        ("files.create", {"path": "notes/restart.txt", "content": "once-only"}, "c3-r-file"),
                        (
                            "mail.send",
                            {"to": SYNTHETIC_RECIPIENT, "subject": "Lost Send", "body": "Send once"},
                            "c3-r-send",
                        ),
                        (
                            "mail.reply",
                            {
                                "to": SYNTHETIC_RECIPIENT,
                                "subject": "Re: Parent",
                                "body": "Reply once",
                                "in_reply_to": "inb-c3-parent",
                            },
                            "c3-r-reply",
                        ),
                        (
                            "mail.draft",
                            {"to": SYNTHETIC_RECIPIENT, "subject": "Lost Draft", "body": "Draft once"},
                            "c3-r-draft",
                        ),
                        (
                            "mail.mark_read",
                            {"message_id": "inb-c3-parent", "expected_read": False},
                            "c3-r-mark",
                        ),
                    ]
                    for op_id, inp, ikey in cases:
                        op = catalog_a.operation(PROJECT_ID, op_id)
                        is_err, body = _parse_mcp_result(
                            await session.call_tool(
                                "custodium.execute",
                                {"capability_request": _v1_request(op, input_data=inp, idempotency_key=ikey)},
                            )
                        )
                        assert is_err and body["error"]["code"] == OUTCOME_UNKNOWN
                        unknown_inv_ids[op_id] = body["error"]["details"]["invocation_id"]

    assert adapter_a.file_write_count == 1
    assert adapter_a.mail_sink.send_count == 2
    assert adapter_a.mail_sink.draft_count == 1
    assert adapter_a.mail_sink.mark_read_count == 1

    # Cold restart: new Catalog + new ScopedEffectAdapter loading ONLY from SQLite + effect_state.json
    restarted_catalog = Catalog(c3_dir / "catalog.db")
    restarted_auth = AuthArcanaAuthPort(default_namespace=NAMESPACE)
    restarted_auth.register_binding(
        tok_a,
        actor_id=ACTOR_ID,
        namespace=NAMESPACE,
        expected_identity=ACTOR_ID,
        scopes=EFFECT_SCOPES,
    )
    restarted_policy = restarted_auth.wrap_policy(
        FilePolicy(
            actors={
                PRINCIPAL: {
                    "projects": {PROJECT_ID: ["read", "write_reversible", "write_irreversible"]},
                    "programs": ["*"],
                }
            }
        )
    )
    restarted_adapter = ScopedEffectAdapter(
        file_root=c3_dir / "confined_files",
        state_path=c3_dir / "effect_state.json",
        max_file_bytes=1024,
        allowed_file_prefixes=("notes/", "reports/"),
        allowed_recipients=(SYNTHETIC_RECIPIENT,),
    )
    restarted_gateway = Gateway(
        restarted_catalog,
        restarted_policy,
        MemorySecrets({"synthetic-alice-effect-binding": "synthetic-unused-credential"}),
        {EFFECT_ADAPTER_KIND: restarted_adapter},
    )

    recovered_modes: dict[str, dict[str, Any]] = {}
    with _ServedMcpContext(restarted_gateway, restarted_auth) as srv_b:
        async with httpx.AsyncClient(headers={"Authorization": f"Bearer {tok_a}"}, timeout=15.0) as client:
            async with streamable_http_client(f"{srv_b.base_url}/mcp", http_client=client) as (read, write, _):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    for op_id, inv_id in unknown_inv_ids.items():
                        is_err, res = _parse_mcp_result(
                            await session.call_tool(
                                "custodium.execute",
                                {"mode": "resume", "invocation_id": inv_id},
                            )
                        )
                        assert not is_err and res["state"] == "succeeded"
                        reconciled_flag = bool(res.get("evidence") and res["evidence"][0].get("reconciled"))
                        recovered_modes[op_id] = {
                            "state": res["state"],
                            "reconciled": reconciled_flag,
                            "action": res["result"]["action"],
                        }

                    # Also verify IDEMPOTENCY_CONFLICT on changed intent over /mcp
                    conflict_codes: dict[str, str] = {}
                    for op_id, bad_inp, orig_ikey in (
                        ("files.create", {"path": "notes/restart.txt", "content": "MUTATED"}, "c3-r-file"),
                        (
                            "mail.send",
                            {"to": SYNTHETIC_RECIPIENT, "subject": "Lost Send", "body": "MUTATED"},
                            "c3-r-send",
                        ),
                        (
                            "mail.draft",
                            {"to": SYNTHETIC_RECIPIENT, "subject": "Lost Draft", "body": "MUTATED"},
                            "c3-r-draft",
                        ),
                    ):
                        op = restarted_catalog.operation(PROJECT_ID, op_id)
                        is_err, body = _parse_mcp_result(
                            await session.call_tool(
                                "custodium.execute",
                                {"capability_request": _v1_request(op, input_data=bad_inp, idempotency_key=orig_ikey)},
                            )
                        )
                        assert is_err and body["error"]["code"] == IDEMPOTENCY_CONFLICT
                        conflict_codes[op_id] = body["error"]["code"]

    assert restarted_adapter.target_call_count == 0
    assert restarted_adapter.reconcile_call_count == 4

    # 2. Unreconciled drop_before_apply preserves OUTCOME_UNKNOWN without duplicate dispatch
    catalog_d, auth_d, adapter_d, gateway_d, tok_d = _make_gateway_env(
        base_dir / "c3_drop",
        card_kwargs={
            "file_idempotency": "reconcile_only",
            "file_fault": "drop_before_apply",
            "mail_send_idempotency": "reconcile_only",
            "mail_send_fault": "drop_before_apply",
            "mail_draft_idempotency": "reconcile_only",
            "mail_draft_fault": "drop_before_apply",
            "mail_mark_read_idempotency": "reconcile_only",
            "mail_mark_read_fault": "drop_before_apply",
        },
    )
    adapter_d.mail_sink.seed_message(
        recipient=SYNTHETIC_RECIPIENT,
        subject="Drop mark_read",
        body="Never mutated",
        message_id="inb-c3-drop",
        is_read=False,
        owner_principal=PRINCIPAL,
    )
    drop_verified: dict[str, str] = {}
    with _ServedMcpContext(gateway_d, auth_d) as srv_d:
        async with httpx.AsyncClient(headers={"Authorization": f"Bearer {tok_d}"}, timeout=15.0) as client:
            async with streamable_http_client(f"{srv_d.base_url}/mcp", http_client=client) as (read, write, _):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    for op_id, inp, ikey in (
                        ("files.create", {"path": "notes/drop.txt", "content": "dropped"}, "c3-d-file"),
                        (
                            "mail.send",
                            {"to": SYNTHETIC_RECIPIENT, "subject": "Drop", "body": "Dropped"},
                            "c3-d-send",
                        ),
                        (
                            "mail.draft",
                            {"to": SYNTHETIC_RECIPIENT, "subject": "DropD", "body": "Dropped"},
                            "c3-d-draft",
                        ),
                        ("mail.mark_read", {"message_id": "inb-c3-drop", "expected_read": False}, "c3-d-mark"),
                    ):
                        op = catalog_d.operation(PROJECT_ID, op_id)
                        e1, b1 = _parse_mcp_result(
                            await session.call_tool(
                                "custodium.execute",
                                {"capability_request": _v1_request(op, input_data=inp, idempotency_key=ikey)},
                            )
                        )
                        assert e1 and b1["error"]["code"] == OUTCOME_UNKNOWN
                        e2, b2 = _parse_mcp_result(
                            await session.call_tool(
                                "custodium.execute",
                                {"mode": "resume", "invocation_id": b1["error"]["details"]["invocation_id"]},
                            )
                        )
                        assert e2 and b2["error"]["code"] == OUTCOME_UNKNOWN
                        drop_verified[op_id] = b2["error"]["code"]
    assert adapter_d.target_call_count == 0
    assert adapter_d.mail_sink.get_message("inb-c3-drop")["is_read"] is False

    # 3. Unsupported provider guarantees fail closed with UNAVAILABLE & target_call_count == 0
    unsupported_cases: dict[str, dict[str, Any]] = {}

    # 3a. idempotency="unsupported"
    cat_u1, auth_u1, ad_u1, gw_u1, tok_u1 = _make_gateway_env(
        base_dir / "c3_u1",
        card_kwargs={"file_idempotency": "unsupported"},
    )
    with _ServedMcpContext(gw_u1, auth_u1) as srv_u1:
        op_u1 = cat_u1.operation(PROJECT_ID, "files.create")
        is_err, b_u1 = await _mcp_call(
            srv_u1.base_url,
            tok_u1,
            "custodium.execute",
            {"capability_request": _v1_request(op_u1, input_data={"path": "notes/u.txt", "content": "x"})},
        )
        assert is_err and b_u1["error"]["code"] == UNAVAILABLE
    assert ad_u1.target_call_count == 0
    unsupported_cases["idempotency_unsupported"] = {"code": b_u1["error"]["code"], "target_call_count": 0}

    # 3b. unsupported required_guarantees (delivery_guarantee)
    cat_u2, auth_u2, ad_u2, gw_u2, tok_u2 = _make_gateway_env(
        base_dir / "c3_u2",
        card_kwargs={"required_guarantees": ["synthetic_allowlist", "delivery_guarantee"]},
    )
    with _ServedMcpContext(gw_u2, auth_u2) as srv_u2:
        op_u2 = cat_u2.operation(PROJECT_ID, "mail.send")
        is_err, b_u2 = await _mcp_call(
            srv_u2.base_url,
            tok_u2,
            "custodium.execute",
            {
                "capability_request": _v1_request(
                    op_u2,
                    input_data={"to": SYNTHETIC_RECIPIENT, "subject": "Guarantee", "body": "Fail"},
                )
            },
        )
        assert is_err and b_u2["error"]["code"] == UNAVAILABLE
        assert b_u2["error"]["details"]["unsupported_guarantees"] == ["delivery_guarantee"]
    assert ad_u2.target_call_count == 0
    unsupported_cases["unsupported_required_guarantee"] = {
        "code": b_u2["error"]["code"],
        "unsupported_guarantees": b_u2["error"]["details"]["unsupported_guarantees"],
        "target_call_count": 0,
    }

    # 3c. provider sink lacking target_key & reconcile support
    no_idem_sink = SyntheticMailSink(supports_target_key=False, supports_reconcile=False)
    cat_u3, auth_u3, ad_u3, gw_u3, tok_u3 = _make_gateway_env(
        base_dir / "c3_u3",
        adapter_kwargs={"mail_sink": no_idem_sink},
    )
    with _ServedMcpContext(gw_u3, auth_u3) as srv_u3:
        op_u3 = cat_u3.operation(PROJECT_ID, "mail.send")
        is_err, b_u3 = await _mcp_call(
            srv_u3.base_url,
            tok_u3,
            "custodium.execute",
            {
                "capability_request": _v1_request(
                    op_u3,
                    input_data={"to": SYNTHETIC_RECIPIENT, "subject": "NoIdem", "body": "Fail"},
                )
            },
        )
        assert is_err and b_u3["error"]["code"] == UNAVAILABLE
    assert ad_u3.target_call_count == 0
    unsupported_cases["provider_missing_idempotency"] = {"code": b_u3["error"]["code"], "target_call_count": 0}

    return {
        "verdict": "PASS",
        "cold_restart_recovery": {
            "modes": recovered_modes,
            "restarted_target_call_count": restarted_adapter.target_call_count,
            "restarted_reconcile_call_count": restarted_adapter.reconcile_call_count,
        },
        "unreconciled_drop_preserves_unknown": {
            "modes": drop_verified,
            "target_call_count": adapter_d.target_call_count,
        },
        "changed_intent_conflicts": conflict_codes,
        "unsupported_provider_guarantees": unsupported_cases,
    }


async def _qualify_effect01_4(base_dir: Path) -> dict[str, Any]:
    """EFFECT-01-4: Dispatch/release/epoch revocation, wrong resource/recipient denials, evidence stages."""
    # 1. Dispatch revocation
    cat_r1, auth_r1, ad_r1, gw_r1, tok_r1 = _make_gateway_env(base_dir / "c4_rev_dispatch")
    actor_r1 = auth_r1.authenticate(tok_r1)
    assert actor_r1 is not None
    assert auth_r1.revoke(PRINCIPAL) is True
    with _ServedMcpContext(gw_r1, auth_r1) as srv_r1:
        r_http = httpx.post(
            f"{srv_r1.base_url}/mcp",
            headers={"Authorization": f"Bearer {tok_r1}"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            timeout=5.0,
        )
        assert r_http.status_code == 401
    # Also verify direct AuthBackedPolicy denies stale actor snapshot with zero target calls
    op_r1 = cat_r1.operation(PROJECT_ID, "files.create")
    try:
        gw_r1.execute(
            actor_r1,
            {"capability_request": _v1_request(op_r1, input_data={"path": "notes/rev.txt", "content": "nope"})},
        )
        raise AssertionError("expected revoked dispatch to fail")
    except CustodiumError as exc:
        assert exc.code in (NOT_FOUND, AUTHZ_DENIED)
        rev_dispatch_policy_code = exc.code
    assert ad_r1.target_call_count == 0

    # 2. Release revocation (execute mail.send over /mcp, revoke, verify HTTP 401 + AuthBackedPolicy zero disclosure)
    cat_r2, auth_r2, ad_r2, gw_r2, tok_r2 = _make_gateway_env(base_dir / "c4_rev_release")
    actor_r2 = auth_r2.authenticate(tok_r2)
    assert actor_r2 is not None
    op_r2 = cat_r2.operation(PROJECT_ID, "mail.send")
    send_cr2 = _v1_request(
        op_r2,
        input_data={"to": SYNTHETIC_RECIPIENT, "subject": "Confidential", "body": "Before revoke"},
        idempotency_key="c4-rev-rel",
    )
    with _ServedMcpContext(gw_r2, auth_r2) as srv_r2:
        is_err, out_r2 = await _mcp_call(srv_r2.base_url, tok_r2, "custodium.execute", {"capability_request": send_cr2})
        assert not is_err and out_r2["state"] == "succeeded"
        assert ad_r2.mail_sink.send_count == 1
        assert auth_r2.revoke(PRINCIPAL) is True

        r_http2 = httpx.post(
            f"{srv_r2.base_url}/mcp",
            headers={"Authorization": f"Bearer {tok_r2}"},
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "custodium.execute", "arguments": {"mode": "status", "invocation_id": out_r2["invocation_id"]}}},
            timeout=5.0,
        )
        assert r_http2.status_code == 401

    for req_payload in (
        {"mode": "status", "invocation_id": out_r2["invocation_id"]},
        {"capability_request": send_cr2},
    ):
        try:
            gw_r2.execute(actor_r2, req_payload)
            raise AssertionError("expected revoked release/replay to fail")
        except CustodiumError as exc:
            assert exc.code in (NOT_FOUND, AUTHZ_DENIED)
            assert "result" not in exc.details
    assert ad_r2.mail_sink.send_count == 1

    # 3. Binding epoch rotation denies resume of OUTCOME_UNKNOWN invocation
    cat_r3, auth_r3, ad_r3, gw_r3, tok_r3 = _make_gateway_env(
        base_dir / "c4_rev_epoch",
        card_kwargs={"file_idempotency": "reconcile_only", "file_fault": "lose_first_reply"},
    )
    actor_r3 = auth_r3.authenticate(tok_r3)
    assert actor_r3 is not None
    op_r3 = cat_r3.operation(PROJECT_ID, "files.create")
    with _ServedMcpContext(gw_r3, auth_r3) as srv_r3:
        is_err, unk_r3 = await _mcp_call(
            srv_r3.base_url,
            tok_r3,
            "custodium.execute",
            {
                "capability_request": _v1_request(
                    op_r3,
                    input_data={"path": "notes/epoch.txt", "content": "epoch1"},
                    idempotency_key="c4-epoch-1",
                )
            },
        )
        assert is_err and unk_r3["error"]["code"] == OUTCOME_UNKNOWN
        assert ad_r3.file_write_count == 1

        new_tok = f"eff-qual-rot-{uuid.uuid4().hex}"
        rotated = auth_r3.update_binding(PRINCIPAL, bearer=new_tok)
        assert rotated.epoch == 2

        r_http3 = httpx.post(
            f"{srv_r3.base_url}/mcp",
            headers={"Authorization": f"Bearer {tok_r3}"},
            json={"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
            timeout=5.0,
        )
        assert r_http3.status_code == 401

    try:
        gw_r3.execute(actor_r3, {"mode": "resume", "invocation_id": unk_r3["error"]["details"]["invocation_id"]})
        raise AssertionError("expected stale epoch resume to fail")
    except CustodiumError as exc:
        assert exc.code in (NOT_FOUND, AUTHZ_DENIED)
        assert "effects" not in exc.details
        epoch_deny_code = exc.code
    assert ad_r3.reconcile_call_count == 0
    assert ad_r3.file_write_count == 1

    # 4. Missing required_scope denied over /mcp with target_call_count == 0
    cat_sc, auth_sc, ad_sc, gw_sc, tok_sc = _make_gateway_env(
        base_dir / "c4_missing_scope",
        scopes=("effect.file:write",),  # missing effect.mail:write
    )
    with _ServedMcpContext(gw_sc, auth_sc) as srv_sc:
        op_sc = cat_sc.operation(PROJECT_ID, "mail.draft")
        is_err, b_sc = await _mcp_call(
            srv_sc.base_url,
            tok_sc,
            "custodium.execute",
            {
                "capability_request": _v1_request(
                    op_sc,
                    input_data={"to": SYNTHETIC_RECIPIENT, "subject": "No scope", "body": "Blocked"},
                )
            },
        )
        assert is_err and b_sc["error"]["code"] == AUTHZ_DENIED
    assert ad_sc.target_call_count == 0

    # 5. Wrong-resource, symlink, wrong-recipient, bulk, cross-principal, out-of-scope mark_read denials over /mcp
    cat_wr, auth_wr, ad_wr, gw_wr, tok_wr = _make_gateway_env(
        base_dir / "c4_wrong_res",
        card_kwargs={"allowed_message_ids": ["inb-allowed-wr"]},
    )
    outside = base_dir / "c4_wrong_res" / "outside.txt"
    outside.write_text("intact-outside", encoding="utf-8")
    sym_parent = ad_wr.file_root / "notes"
    sym_parent.mkdir(parents=True, exist_ok=True)
    (sym_parent / "escape.txt").symlink_to(outside)

    ad_wr.mail_sink.seed_message(
        recipient=OTHER_SYNTHETIC,
        subject="Wrong recipient",
        body="No",
        message_id="inb-other-rcpt",
        is_read=False,
    )
    ad_wr.mail_sink.seed_message(
        recipient=SYNTHETIC_RECIPIENT,
        subject="Other principal",
        body="No",
        message_id="inb-allowed-wr",
        is_read=False,
        owner_principal=f"{NAMESPACE}/bob",
    )
    ad_wr.mail_sink.seed_message(
        recipient=SYNTHETIC_RECIPIENT,
        subject="Out of allowed_message_ids",
        body="No",
        message_id="inb-not-in-scope",
        is_read=False,
        owner_principal=PRINCIPAL,
    )

    denied_file_paths: list[str] = []
    denied_mail_cases: list[str] = []
    denied_mark_read_ids: list[str] = []
    with _ServedMcpContext(gw_wr, auth_wr) as srv_wr:
        async with httpx.AsyncClient(headers={"Authorization": f"Bearer {tok_wr}"}, timeout=15.0) as client:
            async with streamable_http_client(f"{srv_wr.base_url}/mcp", http_client=client) as (read, write, _):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    op_fc = cat_wr.operation(PROJECT_ID, "files.create")
                    for bad_path in (
                        "../outside.txt",
                        "/etc/passwd",
                        "secrets/creds.txt",
                        "notes/escape.txt",
                        "notes/sub/../x.txt",
                    ):
                        is_err, body = _parse_mcp_result(
                            await session.call_tool(
                                "custodium.execute",
                                {
                                    "capability_request": _v1_request(
                                        op_fc,
                                        input_data={"path": bad_path, "content": "blocked"},
                                    )
                                },
                            )
                        )
                        assert is_err and body["error"]["code"] == AUTHZ_DENIED
                        denied_file_paths.append(bad_path)

                    for op_id in ("mail.send", "mail.draft"):
                        op_m = cat_wr.operation(PROJECT_ID, op_id)
                        for label, bad_to, exp_codes in (
                            ("real_domain", "real.user@gmail.com", (AUTHZ_DENIED,)),
                            ("unlisted_synthetic", OTHER_SYNTHETIC, (AUTHZ_DENIED,)),
                            ("comma_bulk", f"{SYNTHETIC_RECIPIENT},{OTHER_SYNTHETIC}", (INVALID_ARGUMENTS, AUTHZ_DENIED)),
                            ("semicolon_bulk", f"{SYNTHETIC_RECIPIENT}; {OTHER_SYNTHETIC}", (INVALID_ARGUMENTS, AUTHZ_DENIED)),
                        ):
                            is_err, body = _parse_mcp_result(
                                await session.call_tool(
                                    "custodium.execute",
                                    {
                                        "capability_request": _v1_request(
                                            op_m,
                                            input_data={"to": bad_to, "subject": "Blocked", "body": "No"},
                                        )
                                    },
                                )
                            )
                            assert is_err and body["error"]["code"] in exp_codes
                            denied_mail_cases.append(f"{op_id}:{label}")

                    op_mr = cat_wr.operation(PROJECT_ID, "mail.mark_read")
                    for bad_mid in ("inb-other-rcpt", "inb-allowed-wr", "inb-not-in-scope"):
                        is_err, body = _parse_mcp_result(
                            await session.call_tool(
                                "custodium.execute",
                                {
                                    "capability_request": _v1_request(
                                        op_mr,
                                        input_data={"message_id": bad_mid, "expected_read": False},
                                    )
                                },
                            )
                        )
                        assert is_err and body["error"]["code"] == AUTHZ_DENIED
                        denied_mark_read_ids.append(bad_mid)

    assert ad_wr.target_call_count == 0
    assert outside.read_text(encoding="utf-8") == "intact-outside"
    for bad_mid in ("inb-other-rcpt", "inb-allowed-wr", "inb-not-in-scope"):
        assert ad_wr.mail_sink.get_message(bad_mid)["is_read"] is False

    # 6. Distinct draft_saved / sent_copy / accepted / delivered evidence stages over /mcp
    sink_stage1 = SyntheticMailSink(accept_on_send=False, confirm_delivery_on_send=False)
    cat_ev1, auth_ev1, _ad_ev1, gw_ev1, tok_ev1 = _make_gateway_env(
        base_dir / "c4_ev1",
        adapter_kwargs={"mail_sink": sink_stage1},
    )
    with _ServedMcpContext(gw_ev1, auth_ev1) as srv_ev1:
        op_dr1 = cat_ev1.operation(PROJECT_ID, "mail.draft")
        is_err, out_dr = await _mcp_call(
            srv_ev1.base_url,
            tok_ev1,
            "custodium.execute",
            {
                "capability_request": _v1_request(
                    op_dr1,
                    input_data={"to": SYNTHETIC_RECIPIENT, "subject": "Stage 0", "body": "Draft only"},
                    idempotency_key="c4-ev-stage0",
                )
            },
        )
        assert not is_err
        ev_stage0 = out_dr["result"]["evidence"]
        assert ev_stage0["draft_saved"]["recorded"] is True
        assert ev_stage0["sent_copy"]["recorded"] is False
        assert ev_stage0["accepted"]["confirmed"] is False
        assert ev_stage0["delivered"]["confirmed"] is False
        assert ev_stage0["delivered"]["status"] == "not_sent"

        op_s1 = cat_ev1.operation(PROJECT_ID, "mail.send")
        is_err, out_s1 = await _mcp_call(
            srv_ev1.base_url,
            tok_ev1,
            "custodium.execute",
            {
                "capability_request": _v1_request(
                    op_s1,
                    input_data={"to": SYNTHETIC_RECIPIENT, "subject": "Stage 1", "body": "Sent copy only"},
                    idempotency_key="c4-ev-stage1",
                )
            },
        )
        assert not is_err
        ev_stage1 = out_s1["result"]["evidence"]
        assert ev_stage1["sent_copy"]["recorded"] is True
        assert ev_stage1["accepted"]["confirmed"] is False
        assert ev_stage1["delivered"]["confirmed"] is False
        assert ev_stage1["delivered"]["status"] == "not_confirmed"

    # Delivery before acceptance must fail closed
    delivery_before_accept_rejected = False
    try:
        sink_stage1.confirm_delivery(out_s1["result"]["message_id"])
    except ValueError:
        delivery_before_accept_rejected = True
    assert delivery_before_accept_rejected is True

    # Stage 2: acceptance confirmed without fabricating delivery
    after_accept = sink_stage1.confirm_acceptance(out_s1["result"]["message_id"])
    assert after_accept["evidence"]["sent_copy"]["recorded"] is True
    assert after_accept["evidence"]["accepted"]["confirmed"] is True
    assert after_accept["evidence"]["delivered"]["confirmed"] is False
    assert after_accept["evidence"]["delivered"]["status"] == "not_confirmed"

    # Stage 3: explicit delivery confirmation
    after_delivery = sink_stage1.confirm_delivery(out_s1["result"]["message_id"])
    assert after_delivery["evidence"]["sent_copy"]["recorded"] is True
    assert after_delivery["evidence"]["accepted"]["confirmed"] is True
    assert after_delivery["evidence"]["delivered"]["confirmed"] is True
    assert after_delivery["evidence"]["delivered"]["status"] == "delivered"

    return {
        "verdict": "PASS",
        "revocation": {
            "dispatch_http_status": r_http.status_code,
            "dispatch_policy_code": rev_dispatch_policy_code,
            "dispatch_target_call_count": ad_r1.target_call_count,
            "release_http_status": r_http2.status_code,
            "release_zero_disclosure": True,
            "release_send_count": ad_r2.mail_sink.send_count,
            "epoch_rotated_to": rotated.epoch,
            "epoch_old_bearer_http_status": r_http3.status_code,
            "epoch_stale_resume_code": epoch_deny_code,
            "epoch_reconcile_call_count": ad_r3.reconcile_call_count,
            "missing_scope_code": b_sc["error"]["code"],
            "missing_scope_target_call_count": ad_sc.target_call_count,
        },
        "wrong_resource_and_recipient_denials": {
            "denied_file_paths": denied_file_paths,
            "denied_mail_cases": denied_mail_cases,
            "denied_mark_read_ids": denied_mark_read_ids,
            "target_call_count": ad_wr.target_call_count,
            "outside_file_intact": True,
        },
        "evidence_stages_distinguished": {
            "stage_0_draft": {
                "draft_saved": ev_stage0["draft_saved"]["recorded"],
                "sent_copy": ev_stage0["sent_copy"]["recorded"],
                "accepted": ev_stage0["accepted"]["confirmed"],
                "delivered_status": ev_stage0["delivered"]["status"],
            },
            "stage_1_sent_copy_only": {
                "sent_copy": ev_stage1["sent_copy"]["recorded"],
                "accepted": ev_stage1["accepted"]["confirmed"],
                "delivered_status": ev_stage1["delivered"]["status"],
                "delivery_before_accept_rejected": delivery_before_accept_rejected,
            },
            "stage_2_accepted_not_delivered": {
                "sent_copy": after_accept["evidence"]["sent_copy"]["recorded"],
                "accepted": after_accept["evidence"]["accepted"]["confirmed"],
                "delivered_status": after_accept["evidence"]["delivered"]["status"],
            },
            "stage_3_delivered": {
                "sent_copy": after_delivery["evidence"]["sent_copy"]["recorded"],
                "accepted": after_delivery["evidence"]["accepted"]["confirmed"],
                "delivered": after_delivery["evidence"]["delivered"]["confirmed"],
                "delivered_status": after_delivery["evidence"]["delivered"]["status"],
            },
        },
    }


def run_effect01_qualification() -> dict[str, Any]:
    """Run the complete reproducible EFFECT-01 qualification over served 3-tool MCP."""
    with tempfile.TemporaryDirectory(prefix="custodium-effect01-qual-") as tmp:
        base_dir = Path(tmp)

        async def _run_all() -> dict[str, Any]:
            served_mcp, e1, e2 = await _qualify_served_mcp_and_effect01_1_and_2(base_dir)
            e3 = await _qualify_effect01_3(base_dir)
            e4 = await _qualify_effect01_4(base_dir)
            return {
                "served_mcp": served_mcp,
                "effect01_1": e1,
                "effect01_2": e2,
                "effect01_3": e3,
                "effect01_4": e4,
            }

        results = asyncio.run(_run_all())

    receipt: dict[str, Any] = {
        "schema": QUAL_RECEIPT_SCHEMA,
        "capability": "EFFECT-01",
        "repo": "Arcanada-one/custodium-arcana",
        "repo_head": _repo_head(),
        "custodium_version": __version__,
        "profile": PROFILE,
        "source_class": "confined_local_file_and_synthetic_mail_sink",
        "results": results,
        "honest_boundaries": {
            "external_smtp_or_gmail_delivery": NOT_MEASURED,
            "deployed_cli_scoped_effect_binding": NOT_MEASURED,
            "notes": [
                "All mail effects run against confined SyntheticMailSink with RFC 2606 .invalid recipients; "
                "zero external mail or bulk messages are transmitted.",
                "ScopedEffectAdapter is bound directly in the served create_app MCP server; "
                "custodium.cli wiring is deferred to the sole repository integrator.",
            ],
            "secrets_present": False,
        },
        "verdict": "PASS_LOCAL_SERVED_MCP_QUALIFICATION",
    }

    serialized = json.dumps(receipt, sort_keys=True)
    if "eff-qual-tok-" in serialized or "eff-qual-rot-" in serialized or "synthetic-unused-credential" in serialized:
        raise RuntimeError("secret or bearer token leaked into qualification receipt")
    return receipt


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m custodium.eval_effect01",
        description="Run reproducible EFFECT-01 qualification over served 3-tool MCP.",
    )
    ap.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional output JSON receipt path.",
    )
    args = ap.parse_args(argv)
    receipt = run_effect01_qualification()
    text = json.dumps(receipt, indent=2, sort_keys=True) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
