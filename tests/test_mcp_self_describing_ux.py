"""Self-describing MCP UX: execute_template in describe, CapabilityRequest v1 hints, value-free schema error details."""

from __future__ import annotations

import asyncio
import json

import pytest

from conftest import ALICE
from custodium.errors import CustodiumError, INVALID_REQUEST
from custodium.server import INSTRUCTIONS, build_mcp


def test_mcp_instructions_and_execute_schema_document_capability_request_v1(gateway):
    mcp = build_mcp(gateway)
    tools = asyncio.run(mcp.list_tools())
    by_name = {t.name: t for t in tools}
    assert "CapabilityRequest v1" in INSTRUCTIONS
    assert "mandate_ref" in INSTRUCTIONS
    exec_tool = by_name["custodium.execute"]
    cr_desc = exec_tool.inputSchema["properties"]["capability_request"]["description"]
    for field in ("schema_version", "request_id", "operation_id", "operation_version",
                  "contract_digest", "context", "input", "mandate_ref", "trace_id"):
        assert field in cr_desc, f"{field} missing from capability_request tool description"


def test_describe_direct_call_operation_returns_ready_execute_template(gateway):
    desc = gateway.describe(ALICE, "demo-work:tasks.list")
    obj = desc["object"]
    assert obj["summary"]["direct_call"] is True
    tpl = obj["execute_template"]
    assert tpl["mode"] == "run"
    cr = tpl["capability_request"]
    assert cr["schema_version"] == "1"
    assert cr["operation_id"] == "tasks.list"
    assert cr["operation_version"] == obj["revision"]
    assert cr["contract_digest"] == obj["contract_digest"]
    assert cr["context"]["project_id"] == "demo-work"
    assert cr["mandate_ref"] is None
    cr["input"] = {"limit": 10}
    res = gateway.execute(ALICE, tpl)
    assert res["state"] == "succeeded"


def test_invalid_capability_request_lists_all_missing_keys_without_echoing_secret_values(gateway):
    secret_canary = "TOP_SECRET_VALUE_SHOULD_NEVER_ECHO_999"
    with pytest.raises(CustodiumError) as ei:
        gateway.execute(ALICE, {"mode": "run", "capability_request": {"bogus_key": secret_canary}})
    err = ei.value
    assert err.code == INVALID_REQUEST
    serialized = json.dumps(err.to_dict())
    assert secret_canary not in serialized
    details = [e["detail"] for e in err.details["errors"]]
    assert any("unexpected properties: bogus_key" in d for d in details)
    for req_key in ("schema_version", "request_id", "operation_id", "operation_version",
                    "contract_digest", "context", "input", "mandate_ref", "trace_id"):
        assert any(f"missing required property '{req_key}'" in d for d in details), (req_key, details)
