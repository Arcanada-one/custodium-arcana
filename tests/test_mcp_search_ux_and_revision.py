"""Regression tests for live 30-question pilot findings: custodium.search UX & int revision coercion."""
from __future__ import annotations

import asyncio
import json

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from custodium.ports import Actor
from custodium.server import build_mcp


class _StubGateway:
    def __init__(self) -> None:
        self.last_execute_req: dict | None = None

    def execute(self, actor: Actor, req: dict) -> dict:
        self.last_execute_req = req
        return {"ok": True, "revision": req.get("revision")}


def _actor() -> Actor:
    return Actor(actor_id="arcanada/kb-bench-local", namespace="arcanada")


def test_custodium_search_tool_description_prevents_kb_search_confusion() -> None:
    mcp = build_mcp(_StubGateway(), actor_of=_actor)  # type: ignore[arg-type]
    tools = asyncio.run(mcp.list_tools())
    by_name = {t.name: t for t in tools}
    desc = by_name["custodium.search"].description or ""
    assert "TOOL CATALOG DISCOVERY ONLY" in desc
    assert "custodium.execute" in desc


def test_custodium_execute_coerces_int_revision_and_rejects_bool_or_oversized() -> None:
    gw = _StubGateway()
    mcp = build_mcp(gw, actor_of=_actor)  # type: ignore[arg-type]

    # Integer revision coerced to string "2"
    asyncio.run(mcp.call_tool("custodium.execute", {"mode": "run", "program_id": "scrutator.hybrid_graph_retrieve", "revision": 2, "arguments": {}}))
    assert gw.last_execute_req is not None
    assert gw.last_execute_req["revision"] == "2"

    # None revision omitted cleanly
    asyncio.run(mcp.call_tool("custodium.execute", {"mode": "run", "program_id": "scrutator.hybrid_graph_retrieve", "arguments": {}}))
    assert "revision" not in (gw.last_execute_req or {})

    # Boolean revision rejected fail-closed
    with pytest.raises(ToolError) as exc_bool:
        asyncio.run(mcp.call_tool("custodium.execute", {"mode": "run", "program_id": "p", "revision": True}))
    assert "not boolean" in str(exc_bool.value) or "validation error" in str(exc_bool.value).lower()

    # Oversized string revision (>64 chars) rejected fail-closed
    with pytest.raises(ToolError) as exc_len:
        asyncio.run(mcp.call_tool("custodium.execute", {"mode": "run", "program_id": "p", "revision": "x" * 65}))
    assert "64" in str(exc_len.value)
