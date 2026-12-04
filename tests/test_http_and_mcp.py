import asyncio
import hashlib
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from custodium import TOOL_NAMES
from custodium.adapters import HttpReadAdapter
from custodium.errors import CustodiumError
from custodium.ports import CallContext, TokenFileAuth
from custodium.server import create_app
from conftest import ALICE, project_card

SEEN = []


class Upstream(BaseHTTPRequestHandler):
    def do_GET(self):
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        SEEN.append({"path": u.path, "query": q, "auth": self.headers.get("X-Api-Key")})
        if u.path == "/v1/moved":  # a redirect that carries a JSON body shaped like a valid result
            body = json.dumps({"data": {"items": [{"id": "x", "title": "From a redirect", "state": "open"}],
                                        "next_cursor": None}}).encode()
            self.send_response(int(q.get("code", 302)))
            self.send_header("Location", "/v1/items")
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        if self.headers.get("X-Api-Key") != "synthetic-secret-value":
            self.send_response(401)
            self.end_headers()
            return
        rows = [{"id": f"h-{i}", "title": f"Remote item {i}", "state": "open"} for i in range(1, 6)]
        start = int(q.get("cursor", 0))
        lim = int(q["limit"])
        page = rows[start:start + lim]
        nxt = str(start + lim) if start + lim < len(rows) else None
        body = json.dumps({"data": {"items": page, "next_cursor": nxt}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def upstream():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    SEEN.clear()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def http_card(base):
    card = project_card("demo-notes")
    card["project_id"] = "demo-http"
    op = card["operations"][0]
    op["operation_id"] = "remote.items.list"
    op["doc"]["title"] = "List remote items"
    op["exec"]["direct_call"] = True
    op["exec"]["adapter"] = {"kind": "http", "config": {
        "base_url": base, "path": "/v1/items", "query": {"state": "state", "limit": "limit", "cursor": "cursor"},
        "result": "data", "auth": {"header": "X-Api-Key", "secret_ref": "demo-http-key"}}}
    return card


def test_http_adapter_serves_the_same_program_and_keeps_the_secret_out(gateway, catalog, upstream):
    catalog.register_project(http_card(upstream))
    out = gateway.execute(ALICE, {"program_id": "items.titles",
                                  "arguments": {"project_id": "demo-http", "state": "open", "limit": 4, "page_size": 3}})
    assert out["state"] == "succeeded"
    assert out["result"] == {"project_id": "demo-http", "titles": [f"Remote item {i}" for i in range(1, 5)],
                             "complete": False, "continuation": "4"}
    assert [s["query"] for s in SEEN] == [{"state": "open", "limit": "3"}, {"state": "open", "limit": "1", "cursor": "3"}]
    assert all(s["auth"] == "synthetic-secret-value" for s in SEEN)
    assert "synthetic-secret-value" not in json.dumps(out)
    stored = catalog.ledger_get(out["invocation_id"])
    assert "synthetic-secret-value" not in json.dumps(stored)


def test_unresolvable_secret_stops_before_any_request(gateway, catalog, upstream):
    card = http_card(upstream)
    card["operations"][0]["exec"]["adapter"]["config"]["auth"]["secret_ref"] = "unmapped"
    catalog.register_project(card)
    with pytest.raises(CustodiumError) as ei:
        gateway.execute(ALICE, {"program_id": "items.titles",
                                "arguments": {"project_id": "demo-http", "state": "open", "limit": 1}})
    assert ei.value.code == "UNAVAILABLE"
    assert SEEN == []  # no request without the secret


@pytest.mark.parametrize("code", [301, 302, 307, 308])
def test_redirect_with_a_json_body_is_not_a_result_and_is_not_followed(upstream, code):
    card = http_card(upstream)
    cfg = card["operations"][0]["exec"]["adapter"]["config"]
    cfg["path"] = "/v1/moved"
    cfg["query"]["code"] = "code"

    class Secrets:
        def resolve(self, ref):
            return "synthetic-secret-value"
    op = card["operations"][0]
    # an injected client that would follow redirects: the adapter must still not follow them
    adapter = HttpReadAdapter(httpx.Client(follow_redirects=True))
    with pytest.raises(CustodiumError) as ei:
        adapter.invoke(op, {"state": "open", "limit": 1, "code": code},
                       CallContext(actor=ALICE, invocation_id="i", call_key="k", secrets=Secrets()))
    assert ei.value.code == "UPSTREAM_ERROR"
    assert str(code) in str(ei.value) and "From a redirect" not in str(ei.value)
    assert [s["path"] for s in SEEN] == ["/v1/moved"]  # the Location was never requested


# ---------------------------------------------------------------- real MCP client over streamable HTTP
def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture
def served(gateway, tmp_path):
    token = "synthetic-test-token-alice"
    tokens = tmp_path / "tokens.json"
    tokens.write_text(json.dumps({"tokens": {hashlib.sha256(token.encode()).hexdigest():
                                             {"actor_id": "alice", "namespace": "demo"}}}))
    app = create_app(gateway, TokenFileAuth(tokens))
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}", token
    server.should_exit = True
    t.join(5)


def test_mcp_client_sees_exactly_three_tools_and_runs_a_program(served):
    base, token = served

    async def go():
        async with streamablehttp_client(base + "/mcp", headers={"Authorization": f"Bearer {token}"}) as (r, w, _):
            async with ClientSession(r, w) as s:
                await s.initialize()
                tools = (await s.list_tools()).tools
                names = sorted(t.name for t in tools)
                schemas = {t.name: t.inputSchema for t in tools}
                annotations = {t.name: t.annotations for t in tools}
                found = await s.call_tool(TOOL_NAMES[0], {"query": "list note titles"})
                ran = await s.call_tool(TOOL_NAMES[2], {"program_id": "items.titles",
                                                        "arguments": {"project_id": "demo-notes", "state": "open", "limit": 2}})
                bad = await s.call_tool(TOOL_NAMES[2], {"program_id": "items.titles", "arguments": {"project_id": "demo-notes"}})
                return names, schemas, annotations, found, ran, bad

    names, schemas, annotations, found, ran, bad = asyncio.run(go())
    assert names == sorted(TOOL_NAMES)
    for sch in schemas.values():
        assert sch["type"] == "object"
        assert not {"anyOf", "oneOf", "allOf", "not"} & set(sch)
    assert annotations["custodium.execute"].readOnlyHint is False
    assert annotations["custodium.execute"].idempotentHint is False
    assert json.loads(found.content[0].text)["discovery"]["candidates"][0]["id"] == "items.titles"
    assert json.loads(ran.content[0].text)["result"]["titles"] == ["Synthetic note 1", "Synthetic note 3"]
    assert bad.isError and "ARGUMENTS_REQUIRED" in bad.content[0].text


def test_unauthenticated_requests_are_refused_and_health_is_open(served):
    base, _ = served
    assert httpx.post(base + "/mcp", json={}).status_code == 401
    assert httpx.post(base + "/mcp", json={}, headers={"Authorization": "Bearer wrong"}).status_code == 401
    h = httpx.get(base + "/health").json()
    assert h["tools"] == list(TOOL_NAMES) and h["profile"] == "custodium.mcp/2"


BAD_BASES = [
    "https://user:pw@example.test", "https://example.test?x=1", "https://example.test#frag",
    "https://example.test/api?x=1", "http://example.test", "ftp://example.test", "https://", "https:///path",
    "http://10.0.0.5:8080",
]


@pytest.mark.parametrize("base", BAD_BASES)
def test_registration_refuses_a_base_that_could_misdirect_a_credential(catalog, base):
    """Agent-SWE target probe at 74aea662: userinfo, query, fragment, non-https remote or empty host is refused."""
    with pytest.raises(CustodiumError) as ei:
        catalog.register_project(http_card(base))
    assert ei.value.code == "INVALID_REQUEST"
    assert "base_url" in ei.value.message


@pytest.mark.parametrize("base", ["https://example.test", "https://example.test:8443/api/", "http://127.0.0.1:9",
                                  "http://localhost:9", "http://[::1]:9"])
def test_registration_accepts_https_and_loopback_http(catalog, base):
    catalog.register_project(http_card(base))


@pytest.mark.parametrize("base", BAD_BASES)
def test_invoke_refuses_a_stored_bad_base_before_resolving_a_secret(base):
    """Defence in depth for rows registered before the registration check: no secret is resolved, nothing is sent."""
    import httpx
    from custodium.adapters import HttpReadAdapter
    from custodium.ports import CallContext
    sent, resolved = [], []

    class Secrets:
        def resolve(self, ref):
            resolved.append(ref)
            return "synthetic-secret-value"

    client = httpx.Client(transport=httpx.MockTransport(lambda r: sent.append(r) or httpx.Response(200, json={})))
    op = http_card(base)["operations"][0]
    with pytest.raises(CustodiumError) as ei:
        HttpReadAdapter(client).invoke(op, {}, CallContext(ALICE, "inv", "key", Secrets()))
    assert "base_url" in ei.value.message
    assert resolved == [] and sent == []
