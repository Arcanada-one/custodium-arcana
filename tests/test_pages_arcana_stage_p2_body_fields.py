"""Mock-transport regression tests for Pages Arcana Stage P2 DEVIL B1 (#17205) body_fields & OAuth2 M2M."""
from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from custodium.adapters import HttpWriteAdapter
from custodium.ports import Actor, CallContext, EnvSecrets, FilePolicy, MemorySecrets

PREVIEW_DIR = Path("/tmp/custodium-consolidated-pages-p2-r3-preview")
PREVIEW_SEED = PREVIEW_DIR / "seed" / "projects" / "pages-arcana.json"
PREVIEW_POLICY = PREVIEW_DIR / "policy" / "prod-policy.json"

# Made-up value, joined at run time: a scanner reads the source and must not find a credential-shaped literal here.
CALLER_VALUE = "eyJ-test-" + "access-token"

EXPECTED_BODY_FIELDS = {
    "pages.create": ["archetype", "css", "html", "title", "ttlDays"],
    "pages.update": ["archetype", "css", "html", "title", "ttlDays"],
    "pages.share": ["rotateToken", "ttlDays", "visibility"],
    "pages.assets.upload": ["contentBase64", "filename", "mimeType"],
}


def _ctx() -> CallContext:
    return CallContext(
        actor=Actor(actor_id="kristy-cloud", namespace="collective-2"),
        invocation_id="inv-pages-p2-test",
        call_key="call-pages-p2-test",
        secrets=MemorySecrets({"pages.caller_token": CALLER_VALUE}),
    )


def _op_def(op_id: str, method: str, path: str, body_fields: list[str] | None) -> dict:
    cfg: dict = {
        "base_url": "https://arcanada.page",
        "method": method,
        "path": path,
        "auth": {
            "header": "Authorization",
            "scheme": "Bearer",
            "secret_ref": "pages.caller_token",
        },
        "timeout_s": 15,
    }
    if body_fields is not None:
        cfg["body_fields"] = body_fields
    return {
        "operation_id": op_id,
        "exec": {
            "risk_class": "write_reversible",
            "idempotency": "target_key",
            "adapter": {
                "kind": "http_write",
                "config": cfg,
            },
        },
    }


@pytest.mark.parametrize(
    "op_id,method,path,args,expected_body",
    [
        (
            "pages.create",
            "POST",
            "/api/v1/pages",
            {
                "archetype": "report",
                "css": "body { color: #111; }",
                "html": "<main><h1>Hello</h1></main>",
                "title": "Q4 Report",
                "ttlDays": 7,
                "unlisted_extra": "must-not-be-sent",
            },
            {
                "archetype": "report",
                "css": "body { color: #111; }",
                "html": "<main><h1>Hello</h1></main>",
                "title": "Q4 Report",
                "ttlDays": 7,
            },
        ),
        (
            "pages.update",
            "PUT",
            "/api/v1/pages/{pageId}",
            {
                "pageId": "pg_123",
                "archetype": "dashboard",
                "css": ".kpi { font-weight: 700; }",
                "html": "<pa-kpi-grid></pa-kpi-grid>",
                "title": "Updated Report",
                "ttlDays": 14,
            },
            {
                "archetype": "dashboard",
                "css": ".kpi { font-weight: 700; }",
                "html": "<pa-kpi-grid></pa-kpi-grid>",
                "title": "Updated Report",
                "ttlDays": 14,
            },
        ),
        (
            "pages.share",
            "POST",
            "/api/v1/pages/{pageId}/share",
            {
                "pageId": "pg_123",
                "rotateToken": True,
                "ttlDays": 3,
                "visibility": "unlisted",
            },
            {
                "rotateToken": True,
                "ttlDays": 3,
                "visibility": "unlisted",
            },
        ),
        (
            "pages.assets.upload",
            "POST",
            "/api/v1/pages/{pageId}/assets",
            {
                "pageId": "pg_123",
                "contentBase64": "iVBORw0KGgoAAAANSUhEUg==",
                "filename": "chart.png",
                "mimeType": "image/png",
            },
            {
                "contentBase64": "iVBORw0KGgoAAAANSUhEUg==",
                "filename": "chart.png",
                "mimeType": "image/png",
            },
        ),
    ],
)
def test_http_write_sends_non_empty_json_body_for_pages_ops(
    op_id: str,
    method: str,
    path: str,
    args: dict,
    expected_body: dict,
) -> None:
    """DEVIL B1 (#17205): HttpWriteAdapter.invoke() MUST forward exact body_fields as non-empty JSON."""
    captured: dict = {}

    def handler(req: httpx.Request) -> httpx.Response:
        captured["method"] = req.method
        captured["url"] = str(req.url)
        captured["auth"] = req.headers.get("authorization")
        captured["idem"] = req.headers.get("x-idempotency-key")
        captured["body"] = json.loads(req.content.decode("utf-8"))
        return httpx.Response(200, json={"ok": True, "id": "pg_123"})

    adapter = HttpWriteAdapter(client=httpx.Client(transport=httpx.MockTransport(handler)))
    op = _op_def(op_id, method, path, EXPECTED_BODY_FIELDS[op_id])
    res = adapter.invoke(op, args, _ctx())

    assert res == {"ok": True, "id": "pg_123"}
    assert captured["method"] == method
    assert captured["auth"] == "Bearer " + CALLER_VALUE
    assert captured["idem"] == "call-pages-p2-test"
    assert captured["body"] == expected_body
    assert captured["body"] != {}
    assert "pageId" not in captured["body"]
    assert "unlisted_extra" not in captured["body"]


def test_http_write_without_body_fields_sends_empty_json_object() -> None:
    """Proves DEVIL B1 root cause: omitting body_fields causes HttpWriteAdapter to send {}."""
    captured: dict = {}

    def handler(req: httpx.Request) -> httpx.Response:
        captured["body"] = json.loads(req.content.decode("utf-8"))
        return httpx.Response(200, json={"ok": True})

    adapter = HttpWriteAdapter(client=httpx.Client(transport=httpx.MockTransport(handler)))
    op = _op_def("pages.create", "POST", "/api/v1/pages", body_fields=None)
    adapter.invoke(op, {"title": "Lost", "html": "<p>Lost</p>"}, _ctx())
    assert captured["body"] == {}


def test_pages_caller_token_oauth2_client_credentials_exchange(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verifies EnvSecrets exchanges PAGES_PILOT_CLIENT_SECRET via OAuth2 client_credentials for pages.caller_token."""
    monkeypatch.setenv("PAGES_PILOT_CLIENT_SECRET", "test-m2m-secret-value")
    captured: dict = {}

    def token_handler(req: httpx.Request) -> httpx.Response:
        captured["url"] = str(req.url)
        captured["auth"] = req.headers.get("authorization")
        captured["body"] = req.content.decode("utf-8")
        return httpx.Response(
            200,
            json={"access_token": "jwt-from-oidc-token", "token_type": "Bearer", "expires_in": 300},
        )

    secrets = EnvSecrets(
        {"pages.caller_token": "PAGES_PILOT_CLIENT_SECRET"},
        oauth_client_credentials={
            "pages.caller_token": {
                "token_url": "https://auth.arcanada.ai/oidc/token",
                "client_id": "pages-arcana-pilot-m2m",
                "scope": "pages:read pages:write pages:share",
                "resource": "https://arcanada.page",
            }
        },
        http_client=httpx.Client(transport=httpx.MockTransport(token_handler)),
    )
    tok = secrets.resolve("pages.caller_token")
    assert tok == "jwt-from-oidc-token"
    assert captured["url"] == "https://auth.arcanada.ai/oidc/token"
    assert captured["auth"].startswith("Basic ")
    assert "grant_type=client_credentials" in captured["body"]
    assert "resource=https%3A%2F%2Farcanada.page" in captured["body"]


@pytest.mark.skipif(not PREVIEW_SEED.exists(), reason="local staged preview not present")
def test_staged_preview_seed_and_policy_end_to_end() -> None:
    """Verifies the actual staged preview seed sends non-empty bodies and enforces Founder Standing Rule (#17187)."""
    seed = json.loads(PREVIEW_SEED.read_text("utf-8"))
    ops = {o["operation_id"]: o for o in seed["operations"]}
    assert len(ops) == 13

    # Exercise all 4 body-carrying staged ops directly through HttpWriteAdapter.invoke()
    samples = {
        "pages.create": {"title": "T", "html": "<p>H</p>", "css": "", "archetype": "report", "ttlDays": 7},
        "pages.update": {"pageId": "p1", "title": "T2", "html": "<p>H2</p>"},
        "pages.share": {"pageId": "p1", "visibility": "unlisted", "ttlDays": 7, "rotateToken": False},
        "pages.assets.upload": {"pageId": "p1", "filename": "a.png", "mimeType": "image/png", "contentBase64": "AA=="},
    }
    for oid, args in samples.items():
        captured_body = None

        def _handler(req: httpx.Request) -> httpx.Response:
            nonlocal captured_body
            captured_body = json.loads(req.content.decode("utf-8"))
            return httpx.Response(200, json={"ok": True})

        adapter = HttpWriteAdapter(client=httpx.Client(transport=httpx.MockTransport(_handler)))
        adapter.invoke(ops[oid], args, _ctx())
        expected = {k: v for k, v in args.items() if k != "pageId"}
        assert captured_body == expected, f"{oid}: sent {captured_body!r}, expected {expected!r}"

    # Verify Founder Standing Rule (#17187) via FilePolicy
    policy = FilePolicy.load(PREVIEW_POLICY)
    allowed_actor = Actor(actor_id="kristy-cloud", namespace="collective-2")
    research_actor = Actor(actor_id="Research-Arcana", namespace="knowledge-collective")
    for actor in (allowed_actor, research_actor):
        assert policy.allows(actor, "pages-arcana", "read", ["pages:read"])
        assert policy.allows(actor, "pages-arcana", "write_reversible", ["pages:write"])
        assert policy.allows(actor, "pages-arcana", "write_reversible", ["pages:share"])
        assert not policy.allows(actor, "pages-arcana", "write_irreversible", ["pages:write"])

    for ns, aid in [
        ("arcanada", "kb-bench-local"),
        ("arcanada", "kb-feeder"),
        ("arcanada", "probe-devil-checkb"),
        ("isolated-contour-a", "any-agent"),
        ("isolated-contour-b", "any-agent"),
    ]:
        ex_actor = Actor(actor_id=aid, namespace=ns)
        assert not policy.allows(ex_actor, "pages-arcana", "read", ["pages:read"])
        assert not policy.allows(ex_actor, "pages-arcana", "write_reversible", ["pages:write"])
