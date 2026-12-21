"""Regression tests for Muneral-Brain #17065: HttpWriteAdapter empty-body 201/202/204 handling."""
from __future__ import annotations

import httpx
import pytest

from custodium.adapters import HttpReadAdapter, HttpWriteAdapter
from custodium.errors import CustodiumError, OutcomeUnknown
from custodium.ports import Actor, CallContext, MemorySecrets


def _ctx() -> CallContext:
    return CallContext(
        actor=Actor(actor_id="arcanada/Muneral-Brain", namespace="arcanada"),
        invocation_id="inv-201-test",
        call_key="call-201-test",
        secrets=MemorySecrets({"muneral.muneral-brain": "mun_test_secret"}),
    )


def _write_op() -> dict:
    return {
        "operation_id": "muneral.task.comment.add",
        "exec": {
            "risk_class": "write_reversible",
            "idempotency": "target_key",
            "adapter": {
                "kind": "http_write",
                "config": {
                    "base_url": "https://api.muneral.com",
                    "path": "/api/v1/tasks/{task_id}/comments",
                    "method": "POST",
                    "body_fields": ["body"],
                    "forward_idempotency_key": True,
                },
            },
        },
    }


def _read_op() -> dict:
    return {
        "operation_id": "muneral.task.get",
        "exec": {
            "risk_class": "read",
            "idempotency": "read_only",
            "adapter": {
                "kind": "http",
                "config": {
                    "base_url": "https://api.muneral.com",
                    "path": "/api/v1/tasks/{task_id}",
                },
            },
        },
    }


@pytest.mark.parametrize("status_code", [200, 201, 202, 204])
def test_http_write_empty_2xx_returns_structured_ok_instead_of_outcome_unknown(status_code: int) -> None:
    """Muneral POST /comments returns HTTP 201 with empty body; must succeed, not OutcomeUnknown."""
    transport = httpx.MockTransport(lambda req: httpx.Response(status_code, content=b""))
    adapter = HttpWriteAdapter(client=httpx.Client(transport=transport))
    res = adapter.invoke(_write_op(), {"task_id": "11111111-2222-4333-8444-555555555555", "body": "hello"}, _ctx())
    assert res == {"ok": True, "http_status": status_code}


def test_http_write_non_empty_non_json_still_raises_outcome_unknown() -> None:
    """Non-empty garbage/HTML after write dispatch MUST still fail closed with OutcomeUnknown."""
    transport = httpx.MockTransport(lambda req: httpx.Response(201, content=b"<html>oops</html>"))
    adapter = HttpWriteAdapter(client=httpx.Client(transport=transport))
    with pytest.raises(OutcomeUnknown, match="non-JSON after write dispatch"):
        adapter.invoke(_write_op(), {"task_id": "11111111-2222-4333-8444-555555555555", "body": "hello"}, _ctx())


def test_http_read_empty_200_still_fails_closed_while_204_succeeds() -> None:
    """Reads with empty 200 MUST still raise CustodiumError; 204 No Content succeeds."""
    t200 = httpx.MockTransport(lambda req: httpx.Response(200, content=b""))
    r200 = HttpReadAdapter(client=httpx.Client(transport=t200))
    with pytest.raises(CustodiumError, match="non-JSON"):
        r200.invoke(_read_op(), {"task_id": "11111111-2222-4333-8444-555555555555"}, _ctx())

    t204 = httpx.MockTransport(lambda req: httpx.Response(204, content=b""))
    r204 = HttpReadAdapter(client=httpx.Client(transport=t204))
    assert r204.invoke(_read_op(), {"task_id": "11111111-2222-4333-8444-555555555555"}, _ctx()) == {
        "ok": True,
        "http_status": 204,
    }
