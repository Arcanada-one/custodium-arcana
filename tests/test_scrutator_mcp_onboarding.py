"""Track 1 Phase A tests for Scrutator MCP onboarding (C1.1-C1.6).

Covers:
- C1.1: HttpReadAdapter POST-read (strict risk_class=='read' & idempotency=='read_only', body allowlist)
- C1.2: HttpWriteAdapter DELETE with query params + optional JSON body + OutcomeUnknown on transport/5xx
- C1.3: HttpWriteAdapter.reconcile() declarative readback + Gateway mode='resume' recovery
- C1.4: check_base_url() explicit private-mesh allowlist (fail-closed default, exact host:port, no public HTTP)
- C1.5: Per-operation max_response_bytes & timeout_s bounds + nginx client_max_body_size
- C1.6: CLI --scrutator-config wiring into _gateway()
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from custodium.adapters import (
    HTTP_WRITE_METHODS,
    MAX_CONFIGURED_RESPONSE_BYTES,
    MAX_HTTP_TIMEOUT_S,
    PRIVATE_MESH_ALLOWLIST_ENV,
    HttpReadAdapter,
    HttpWriteAdapter,
    check_base_url,
    check_http_read_config,
    check_http_write_config,
    check_timeout_s,
    parse_private_mesh_allowlist,
)
from custodium.catalog import Catalog
from custodium.cli import SCRUTATOR_CONFIG_SCHEMA, _build_parser, _gateway, load_scrutator_adapter_from_config
from custodium.errors import INVALID_REQUEST, OUTCOME_UNKNOWN, UPSTREAM_ERROR, CustodiumError, OutcomeUnknown
from custodium.gateway import Gateway
from custodium.kb_projector import (
    KBProjectionSearchAdapter,
    compute_scrutator_content_hash,
    compute_scrutator_doc_id,
)
from custodium.ports import (
    OAUTH_CLIENT_CREDENTIALS_ENV,
    Actor,
    CallContext,
    EnvSecrets,
    FilePolicy,
    MemorySecrets,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _ctx(call_key: str = "ck-001", secrets: dict[str, str] | None = None) -> CallContext:
    return CallContext(
        actor=Actor(actor_id="agent-1", namespace="arcanada"),
        invocation_id="inv-001",
        call_key=call_key,
        secrets=MemorySecrets(secrets or {"scrutator.reader": "tok-read", "scrutator.feeder": "tok-feed"}),
    )


# ---------------------------------------------------------------------------
# C1.1: HttpReadAdapter POST-read
# ---------------------------------------------------------------------------


def test_c1_1_http_read_post_allowlist_and_fixed_body():
    seen: list[tuple[str, str, dict, dict]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, str(request.url), dict(request.headers), json.loads(request.content.decode())))
        return httpx.Response(200, json={"hits": [{"chunk_id": "c1"}], "telemetry": {"total_ms": 12.0}})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    adapter = HttpReadAdapter(client=client)
    op = {
        "project_id": "scrutator",
        "operation_id": "scrutator.search",
        "exec": {
            "risk_class": "read",
            "idempotency": "read_only",
            "adapter": {
                "kind": "http",
                "config": {
                    "base_url": "https://scrutator.internal",
                    "method": "POST",
                    "path": "/v1/search",
                    "body_fields": ["query", "namespace", "limit"],
                    "fixed_body": {"include_telemetry": True},
                    "timeout_s": 30,
                    "max_response_bytes": 2 * 1024 * 1024,
                    "auth": {"header": "Authorization", "scheme": "Bearer", "secret_ref": "scrutator.reader"},
                },
            },
        },
    }
    args = {
        "query": "graph retrieval",
        "namespace": "arcanada-books-kb",
        "limit": 10,
        "raw_url": "https://evil.example/steal",
        "headers": {"X-Injected": "bad"},
        "extra_unlisted": "must_be_dropped",
    }
    res = adapter.invoke(op, args, _ctx())
    assert res["hits"] == [{"chunk_id": "c1"}]
    assert len(seen) == 1
    method, url, headers, body = seen[0]
    assert method == "POST"
    assert url == "https://scrutator.internal/v1/search"
    assert headers["authorization"] == "Bearer tok-read"
    assert "x-injected" not in headers
    assert body == {
        "query": "graph retrieval",
        "namespace": "arcanada-books-kb",
        "limit": 10,
        "include_telemetry": True,
    }


@pytest.mark.parametrize("bad_risk", ["write_reversible", "write_irreversible", "", None])
def test_c1_1_http_read_post_rejects_non_read_risk_class(bad_risk):
    adapter = HttpReadAdapter(client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={}))))
    op = {
        "exec": {
            "risk_class": bad_risk,
            "idempotency": "read_only",
            "adapter": {
                "kind": "http",
                "config": {"base_url": "https://scrutator.internal", "method": "POST", "path": "/v1/search"},
            },
        }
    }
    with pytest.raises(CustodiumError) as exc:
        adapter.invoke(op, {}, _ctx())
    assert exc.value.code == UPSTREAM_ERROR


@pytest.mark.parametrize("bad_idem", ["target_key", "reconcile_only", "none", "", None])
def test_c1_1_http_read_post_rejects_non_read_only_idempotency(bad_idem):
    adapter = HttpReadAdapter(client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={}))))
    op = {
        "exec": {
            "risk_class": "read",
            "idempotency": bad_idem,
            "adapter": {
                "kind": "http",
                "config": {"base_url": "https://scrutator.internal", "method": "POST", "path": "/v1/search"},
            },
        }
    }
    with pytest.raises(CustodiumError) as exc:
        adapter.invoke(op, {}, _ctx())
    assert exc.value.code == UPSTREAM_ERROR
    assert "read_only" in exc.value.message


def test_c1_1_http_read_rejects_unsupported_method_and_overlapping_body_keys():
    with pytest.raises(CustodiumError) as exc:
        check_http_read_config({"method": "DELETE"}, "op", INVALID_REQUEST, risk_class="read", idempotency="read_only")
    assert exc.value.code == INVALID_REQUEST

    with pytest.raises(CustodiumError) as exc2:
        check_http_read_config(
            {"method": "POST", "body_fields": ["q"], "fixed_body": {"q": "fixed"}},
            "op",
            INVALID_REQUEST,
            risk_class="read",
            idempotency="read_only",
        )
    assert exc2.value.code == INVALID_REQUEST


def test_c1_1_http_read_post_transport_error_is_custodium_error_not_outcome_unknown():
    def fail_transport(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout")

    adapter = HttpReadAdapter(client=httpx.Client(transport=httpx.MockTransport(fail_transport)))
    op = {
        "exec": {
            "risk_class": "read",
            "idempotency": "read_only",
            "adapter": {
                "kind": "http",
                "config": {"base_url": "https://scrutator.internal", "method": "POST", "path": "/v1/search"},
            },
        }
    }
    with pytest.raises(CustodiumError) as exc:
        adapter.invoke(op, {}, _ctx())
    assert exc.value.code == UPSTREAM_ERROR


# ---------------------------------------------------------------------------
# C1.2: HttpWriteAdapter DELETE with query + optional JSON body
# ---------------------------------------------------------------------------


def test_c1_2_delete_in_http_write_methods_query_only_and_query_plus_body():
    assert "DELETE" in HTTP_WRITE_METHODS
    captured: list[tuple[str, str, bytes, dict]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append((request.method, str(request.url), request.content, dict(request.headers)))
        return httpx.Response(200, json={"deleted": True})

    adapter = HttpWriteAdapter(client=httpx.Client(transport=httpx.MockTransport(handler)))

    # 1. Query-only DELETE (no body_fields / fixed_body)
    op_query_only = {
        "exec": {
            "risk_class": "write_reversible",
            "idempotency": "target_key",
            "adapter": {
                "kind": "http_write",
                "config": {
                    "base_url": "https://scrutator.internal",
                    "method": "DELETE",
                    "path": "/v1/index",
                    "query": {"namespace": "namespace", "source_path": "source_path"},
                },
            },
        }
    }
    res1 = adapter.invoke(op_query_only, {"namespace": "arcanada-books-kb", "source_path": "books/a.md"}, _ctx("ck-del-1"))
    assert res1 == {"deleted": True}
    assert captured[0][0] == "DELETE"
    assert "namespace=arcanada-books-kb" in captured[0][1]
    assert "source_path=books%2Fa.md" in captured[0][1]
    assert captured[0][2] == b""
    assert captured[0][3]["x-idempotency-key"] == "ck-del-1"

    # 2. DELETE with query params AND optional JSON body
    op_query_and_body = {
        "exec": {
            "risk_class": "write_reversible",
            "idempotency": "target_key",
            "adapter": {
                "kind": "http_write",
                "config": {
                    "base_url": "https://scrutator.internal",
                    "method": "DELETE",
                    "path": "/v1/edges",
                    "query": {"namespace": "namespace"},
                    "body_fields": ["edge_ids"],
                    "fixed_body": {"tombstone": True},
                },
            },
        }
    }
    res2 = adapter.invoke(
        op_query_and_body,
        {"namespace": "arcanada-books-kb", "edge_ids": ["e1", "e2"], "ignored": "x"},
        _ctx("ck-del-2"),
    )
    assert res2 == {"deleted": True}
    assert captured[1][0] == "DELETE"
    assert "namespace=arcanada-books-kb" in captured[1][1]
    assert json.loads(captured[1][2].decode()) == {"edge_ids": ["e1", "e2"], "tombstone": True}
    assert captured[1][3]["x-idempotency-key"] == "ck-del-2"


def test_c1_2_delete_transport_error_raises_outcome_unknown():
    def fail(request: httpx.Request) -> httpx.Response:
        raise httpx.RemoteProtocolError("dropped")

    adapter = HttpWriteAdapter(client=httpx.Client(transport=httpx.MockTransport(fail)))
    op = {
        "exec": {
            "risk_class": "write_reversible",
            "idempotency": "target_key",
            "adapter": {
                "kind": "http_write",
                "config": {"base_url": "https://scrutator.internal", "method": "DELETE", "path": "/v1/index"},
            },
        }
    }
    with pytest.raises(OutcomeUnknown):
        adapter.invoke(op, {}, _ctx())


# ---------------------------------------------------------------------------
# C1.3: HttpWriteAdapter.reconcile() declarative readback + Gateway resume
# ---------------------------------------------------------------------------


def test_c1_3_reconcile_without_config_returns_false():
    adapter = HttpWriteAdapter(client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={}))))
    op = {"exec": {"adapter": {"kind": "http_write", "config": {"base_url": "https://scrutator.internal"}}}}
    assert adapter.reconcile(op, {}, _ctx()) == (False, None)


def test_c1_3_reconcile_get_chunks_matches_scrutator_doc_id_and_content_hash():
    ns = "arcanada-books-kb"
    sp = "books/pkg-001/document.md#part-0"
    content = "<a id=\"p0001\"></a>Hello world"
    expected_doc_id = compute_scrutator_doc_id(ns, sp)
    expected_hash = compute_scrutator_content_hash(content)

    seen_urls: list[str] = []
    seen_auth: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        seen_auth.append(request.headers.get("authorization", ""))
        return httpx.Response(
            200,
            json={
                "chunks": [
                    {"doc_id": "other", "content_hash": "sha256:0000"},
                    {"doc_id": expected_doc_id, "content_hash": expected_hash, "chunk_count": 3},
                ]
            },
        )

    adapter = HttpWriteAdapter(client=httpx.Client(transport=httpx.MockTransport(handler)))
    op = {
        "project_id": "scrutator",
        "operation_id": "scrutator.index.batch",
        "exec": {
            "risk_class": "write_reversible",
            "idempotency": "reconcile_only",
            "adapter": {
                "kind": "http_write",
                "config": {
                    "base_url": "https://scrutator.internal",
                    "method": "POST",
                    "path": "/v1/index",
                    "auth": {"header": "X-KB-Feeder-Token", "secret_ref": "scrutator.feeder"},
                    "reconcile": {
                        "method": "GET",
                        "path_template": "/v1/chunks",
                        "query_map": {"namespace": "namespace", "doc_id": "$scrutator_doc_id"},
                        "items_path": "chunks",
                        "match_fields": {
                            "doc_id": "$scrutator_doc_id",
                            "content_hash": "$scrutator_content_hash",
                        },
                        "auth": {"header": "Authorization", "scheme": "Bearer", "secret_ref": "scrutator.reader"},
                    },
                },
            },
        },
    }
    found, rec = adapter.reconcile(op, {"namespace": ns, "source_path": sp, "content": content}, _ctx())
    assert found is True
    assert rec == {"doc_id": expected_doc_id, "content_hash": expected_hash, "chunk_count": 3}
    assert f"doc_id={expected_doc_id}" in seen_urls[0]
    assert seen_auth[0] == "Bearer tok-read"


def test_c1_3_reconcile_post_fetch_and_gateway_resume_recovers_outcome_unknown(tmp_path: Path):
    ns = "arcanada-books-kb"
    sp = "books/pkg-002/document.md#part-0"
    content = "<a id=\"p0001\"></a>Chapter 1"
    expected_doc_id = compute_scrutator_doc_id(ns, sp)
    expected_hash = compute_scrutator_content_hash(content)

    state = {"ingest_calls": 0, "reconcile_calls": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/book-package/ingest":
            state["ingest_calls"] += 1
            # Simulate write applied on upstream, then transport dropped reply
            raise httpx.ReadTimeout("upstream reply dropped after commit")
        if request.url.path == "/v1/fetch":
            state["reconcile_calls"] += 1
            body = json.loads(request.content.decode())
            assert body == {"namespace": ns, "doc_id": expected_doc_id, "include_metadata": True}
            return httpx.Response(
                200,
                json={"doc_id": expected_doc_id, "content_hash": expected_hash, "chunks_indexed": 4},
            )
        return httpx.Response(404, json={"detail": "not found"})

    cat = Catalog(tmp_path / "catalog.db")
    cat.register_project(
        {
            "schema_version": "custodium.project/1",
            "project_id": "scrutator",
            "namespace": "arcanada",
            "title": "Scrutator",
            "purpose": "Search and ingest",
            "operations": [
                {
                    "operation_id": "scrutator.book_package.ingest",
                    "version": 1,
                    "doc": {"title": "Ingest book package", "purpose": "Ingest bounded book-package/2 batch"},
                    "exec": {
                        "direct_call": True,
                        "risk_class": "write_reversible",
                        "idempotency": "reconcile_only",
                        "input_schema": {
                            "type": "object",
                            "additionalProperties": False,
                            "required": ["namespace", "source_path", "content"],
                            "properties": {
                                "namespace": {"type": "string"},
                                "source_path": {"type": "string"},
                                "content": {"type": "string"},
                            },
                        },
                        "output_schema": {"type": "object"},
                        "adapter": {
                            "kind": "http_write",
                            "config": {
                                "base_url": "https://scrutator.internal",
                                "method": "POST",
                                "path": "/v1/book-package/ingest",
                                "body_fields": ["namespace", "source_path", "content"],
                                "timeout_s": 120,
                                "auth": {"header": "X-KB-Feeder-Token", "secret_ref": "scrutator.feeder"},
                                "reconcile": {
                                    "method": "POST",
                                    "path_template": "/v1/fetch",
                                    "body_map": {"namespace": "namespace", "doc_id": "$scrutator_doc_id"},
                                    "fixed_body": {"include_metadata": True},
                                    "match_fields": {
                                        "doc_id": "$scrutator_doc_id",
                                        "content_hash": "$scrutator_content_hash",
                                    },
                                    "auth": {"header": "Authorization", "scheme": "Bearer", "secret_ref": "scrutator.reader"},
                                },
                            },
                        },
                    },
                }
            ],
        }
    )

    policy = FilePolicy(actors={"arcanada/feeder": {"projects": {"scrutator": ["read", "write_reversible"]}, "programs": []}})
    secrets = MemorySecrets({"scrutator.feeder": "tok-feed", "scrutator.reader": "tok-read"})
    write_adapter = HttpWriteAdapter(client=httpx.Client(transport=httpx.MockTransport(handler)))
    gw = Gateway(cat, policy, secrets, {"http_write": write_adapter})
    actor = Actor(actor_id="feeder", namespace="arcanada")

    registered_op = cat.operation("scrutator", "scrutator.book_package.ingest")
    assert registered_op is not None
    req = {
        "capability_request": {
            "schema_version": "1",
            "request_id": "req-ingest-002",
            "operation_id": registered_op["operation_id"],
            "operation_version": registered_op["version"],
            "contract_digest": registered_op["contract_digest"],
            "context": {
                "project_id": registered_op["project_id"],
                "environment": "test",
                "purpose": "reconcile test",
            },
            "input": {"namespace": ns, "source_path": sp, "content": content},
            "mandate_ref": None,
            "trace_id": "trace-ingest-002",
        },
        "idempotency_key": "ingest-pkg-002-batch-0",
    }

    # Attempt 1: hits OutcomeUnknown
    with pytest.raises(CustodiumError) as first_exc:
        gw.execute(actor, req)
    assert first_exc.value.code == OUTCOME_UNKNOWN
    inv_id = first_exc.value.details["invocation_id"]
    assert state["ingest_calls"] == 1
    assert state["reconcile_calls"] == 0

    # Attempt 2: mode="resume" runs reconcile() without repeating POST /v1/book-package/ingest
    resumed = gw.execute(actor, {"mode": "resume", "invocation_id": inv_id})
    assert state["ingest_calls"] == 1
    assert state["reconcile_calls"] == 1
    assert resumed["state"] == "succeeded"
    assert resumed["result"] == {"doc_id": expected_doc_id, "content_hash": expected_hash, "chunks_indexed": 4}


def test_c1_3_reconcile_404_mismatch_and_expect_absent():
    ns = "arcanada-books-kb"
    sp = "books/pkg-003/document.md"
    doc_id = compute_scrutator_doc_id(ns, sp)

    # 404 when expect_absent=False -> (False, None)
    adapter_404 = HttpWriteAdapter(client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404, json={}))))
    op_present = {
        "exec": {
            "adapter": {
                "kind": "http_write",
                "config": {
                    "base_url": "https://scrutator.internal",
                    "reconcile": {
                        "method": "GET",
                        "path_template": "/v1/chunks",
                        "query_map": {"doc_id": "$scrutator_doc_id"},
                        "match_fields": {"doc_id": "$scrutator_doc_id"},
                    },
                },
            }
        }
    }
    assert adapter_404.reconcile(op_present, {"namespace": ns, "source_path": sp}, _ctx()) == (False, None)

    # 404 when expect_absent=True -> (True, {"reconciled": True, "absent": True})
    op_absent = {
        "exec": {
            "adapter": {
                "kind": "http_write",
                "config": {
                    "base_url": "https://scrutator.internal",
                    "method": "DELETE",
                    "reconcile": {
                        "method": "GET",
                        "path_template": "/v1/chunks",
                        "query_map": {"doc_id": "$scrutator_doc_id"},
                        "match_fields": {"doc_id": "$scrutator_doc_id"},
                        "expect_absent": True,
                    },
                },
            }
        }
    }
    found, res = adapter_404.reconcile(op_absent, {"namespace": ns, "source_path": sp}, _ctx())
    assert found is True
    assert res == {"reconciled": True, "absent": True}

    # 500 during reconcile -> raises CustodiumError (never falsely claims absent or matched)
    adapter_500 = HttpWriteAdapter(client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(500, json={}))))
    with pytest.raises(CustodiumError) as exc500:
        adapter_500.reconcile(op_present, {"namespace": ns, "source_path": sp}, _ctx())
    assert exc500.value.code == UPSTREAM_ERROR

    # Invalid reconcile config rejected fail-closed
    with pytest.raises(CustodiumError):
        check_http_write_config(
            {"method": "POST", "reconcile": {"method": "DELETE", "path_template": "/v1/chunks", "match_fields": {"id": "id"}}},
            "op",
        )
    with pytest.raises(CustodiumError):
        check_http_write_config(
            {"method": "POST", "reconcile": {"method": "GET", "path_template": "/v1/../secret", "match_fields": {"id": "id"}}},
            "op",
        )
    assert len(doc_id) == 16


def test_c1_3_reconcile_top_level_array_with_empty_or_none_items_path():
    # Empty string and None items_path are both admitted; whitespace-only or non-string rejected.
    check_http_write_config(
        {
            "method": "POST",
            "reconcile": {
                "method": "GET",
                "path_template": "/v1/chunks",
                "items_path": "",
                "match_fields": {"source_path": "documents.0.source_path"},
            },
        },
        "op",
    )
    check_http_write_config(
        {
            "method": "POST",
            "reconcile": {
                "method": "GET",
                "path_template": "/v1/chunks",
                "items_path": None,
                "match_fields": {"metadata.package_id": "package_id"},
            },
        },
        "op",
    )
    for bad_items_path in ("   ", 123, []):
        with pytest.raises(CustodiumError):
            check_http_write_config(
                {
                    "method": "POST",
                    "reconcile": {
                        "method": "GET",
                        "path_template": "/v1/chunks",
                        "items_path": bad_items_path,
                        "match_fields": {"source_path": "source_path"},
                    },
                },
                "op",
            )

    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        return httpx.Response(
            200,
            json=[
                {
                    "chunk_id": "11111111-1111-1111-1111-111111111111",
                    "chunk_index": 0,
                    "source_path": "books/pkg-009/document.md#part-0",
                    "source_type": "md",
                    "content_preview": "Chapter 1",
                    "metadata": {"package_id": "pkg-009"},
                }
            ],
        )

    adapter = HttpWriteAdapter(client=httpx.Client(transport=httpx.MockTransport(handler)))
    for items_path in ("", None):
        op = {
            "exec": {
                "adapter": {
                    "kind": "http_write",
                    "config": {
                        "base_url": "https://scrutator.internal",
                        "method": "POST",
                        "path": "/v1/book-package/ingest",
                        "reconcile": {
                            "method": "GET",
                            "path_template": "/v1/chunks",
                            "query_map": {
                                "namespace": "namespace",
                                "source_path": "document_slices.0.source_path",
                                "package_id": "package_id",
                            },
                            "items_path": items_path,
                            "match_fields": {"metadata.package_id": "package_id"},
                        },
                    },
                }
            }
        }
        found, rec = adapter.reconcile(
            op,
            {
                "namespace": "arcanada-books-kb",
                "package_id": "pkg-009",
                "document_slices": [{"source_path": "books/pkg-009/document.md#part-0", "content": "hi"}],
            },
            _ctx(),
        )
        assert found is True
        assert rec["chunk_id"] == "11111111-1111-1111-1111-111111111111"
        assert rec["metadata"]["package_id"] == "pkg-009"
    assert "source_path=books%2Fpkg-009%2Fdocument.md%23part-0" in seen_urls[0]
    assert "package_id=pkg-009" in seen_urls[0]

    # Empty top-level array with expect_absent=True -> reconciled absent
    empty_adapter = HttpWriteAdapter(client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json=[]))))
    op_del = {
        "exec": {
            "adapter": {
                "kind": "http_write",
                "config": {
                    "base_url": "https://scrutator.internal",
                    "method": "DELETE",
                    "reconcile": {
                        "method": "GET",
                        "path_template": "/v1/chunks",
                        "query_map": {"namespace": "namespace", "source_path": "source_path"},
                        "items_path": "",
                        "match_fields": {"source_path": "source_path"},
                        "expect_absent": True,
                    },
                },
            }
        }
    }
    assert empty_adapter.reconcile(op_del, {"namespace": "arcanada-books-kb", "source_path": "books/a.md"}, _ctx()) == (
        True,
        {"reconciled": True, "absent": True},
    )


# ---------------------------------------------------------------------------
# C1.4: Private-mesh allowlist in check_base_url() + docker-compose.prod.yml
# ---------------------------------------------------------------------------


def test_c1_4_private_mesh_allowlist_fail_closed_by_default(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv(PRIVATE_MESH_ALLOWLIST_ENV, raising=False)
    # Loopback HTTP and public HTTPS still allowed
    assert check_base_url("http://127.0.0.1:8310", "test") == "http://127.0.0.1:8310"
    assert check_base_url("https://scrutator.arcanada.ai", "test") == "https://scrutator.arcanada.ai"
    # Tailscale CGNAT & Docker host-gateway HTTP REJECTED by default
    with pytest.raises(CustodiumError):
        check_base_url("http://100.90.7.20:8310", "test")
    with pytest.raises(CustodiumError):
        check_base_url("http://host.docker.internal:8310", "test")


def test_c1_4_private_mesh_allowlist_exact_match_and_public_rejection(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(
        PRIVATE_MESH_ALLOWLIST_ENV,
        "100.90.7.20:8310,host.docker.internal:8310,8.8.8.8:80,example.com:80,*:8310,100.90.7.20",
    )
    # Public IP, public domain, wildcard, and bare host without port are NEVER admitted
    parsed = parse_private_mesh_allowlist(None)
    assert parsed == frozenset({("100.90.7.20", 8310), ("host.docker.internal", 8310)})

    # Exact matches pass
    assert check_base_url("http://100.90.7.20:8310/", "test") == "http://100.90.7.20:8310"
    assert check_base_url("http://host.docker.internal:8310", "test") == "http://host.docker.internal:8310"

    # Wrong port, wrong host, missing port, public IP/domain, userinfo/query all fail closed
    for bad in (
        "http://100.90.7.20:8311",
        "http://100.90.7.21:8310",
        "http://100.90.7.20",
        "http://8.8.8.8:80",
        "http://example.com:80",
        "http://user@100.90.7.20:8310",
        "http://100.90.7.20:8310?x=1",
    ):
        with pytest.raises(CustodiumError):
            check_base_url(bad, "test")


def test_c1_4_docker_compose_prod_wires_host_gateway_and_scrutator_runtime_env():
    compose = (REPO_ROOT / "docker-compose.prod.yml").read_text(encoding="utf-8")
    assert "host.docker.internal:host-gateway" in compose
    # Must stay unset in environment: (fail-closed empty default, and avoids overriding env_file).
    assert "CUSTODIUM_PRIVATE_MESH_HTTP_ALLOWLIST:" not in compose
    assert "host.docker.internal:8310" not in compose
    assert "path: /etc/custodium-prod/runtime-mesh.env" in compose
    assert "required: false" in compose
    assert "CUSTODIUM_OAUTH_CLIENT_CREDENTIALS_JSON:" in compose
    assert "scrutator.reader" in compose
    assert "https://auth.arcanada.ai/oidc/token" in compose


# ---------------------------------------------------------------------------
# C1.5: max_response_bytes, timeout_s bounds, and nginx client_max_body_size
# ---------------------------------------------------------------------------


def test_c1_5_timeout_and_response_size_bounds_and_nginx():
    assert check_timeout_s({}, "op") == 10.0
    assert check_timeout_s({"timeout_s": 30}, "op") == 30.0
    assert check_timeout_s({"timeout_s": 120}, "op") == MAX_HTTP_TIMEOUT_S

    for bad_timeout in (0, -5, 120.1, True, False, "30", float("inf"), float("nan")):
        with pytest.raises(CustodiumError):
            check_timeout_s({"timeout_s": bad_timeout}, "op")

    # 2 MiB response cap accepted on POST-read
    check_http_read_config(
        {"method": "POST", "max_response_bytes": 2 * 1024 * 1024, "timeout_s": 30},
        "op",
        risk_class="read",
        idempotency="read_only",
    )
    with pytest.raises(CustodiumError):
        check_http_read_config(
            {"method": "POST", "max_response_bytes": MAX_CONFIGURED_RESPONSE_BYTES + 1},
            "op",
            risk_class="read",
            idempotency="read_only",
        )

    nginx_conf = (REPO_ROOT / "deploy" / "nginx" / "custodium.arcanada.ai.conf").read_text(encoding="utf-8")
    assert "client_max_body_size 4m;" in nginx_conf


# ---------------------------------------------------------------------------
# C1.6: CLI --scrutator-config wiring
# ---------------------------------------------------------------------------


def test_c1_6_cli_scrutator_config_parser_and_gateway_wiring(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    cat_path = tmp_path / "catalog.db"
    Catalog(cat_path)
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps({"actors": {}}), encoding="utf-8")
    secrets_map_path = tmp_path / "secrets-map.json"
    secrets_map_path.write_text(json.dumps({"scrutator.reader": "TEST_SCRUTATOR_READER"}), encoding="utf-8")
    monkeypatch.setenv("TEST_SCRUTATOR_READER", "secret-token")

    scrutator_cfg_path = tmp_path / "scrutator.json"
    scrutator_cfg_path.write_text(
        json.dumps(
            {
                "schema": SCRUTATOR_CONFIG_SCHEMA,
                "base_url": "https://scrutator.internal",
                "namespace": "arcanada-books-kb",
                "bearer_secret_ref": "scrutator.reader",
                "timeout_s": 30,
                "fallback_mode": "stale_unavailable",
            }
        ),
        encoding="utf-8",
    )

    parser = _build_parser()
    parsed = parser.parse_args(
        [
            "serve",
            "--catalog",
            str(cat_path),
            "--policy",
            str(policy_path),
            "--tokens",
            str(tmp_path / "tokens.json"),
            "--secrets-map",
            str(secrets_map_path),
            "--scrutator-config",
            str(scrutator_cfg_path),
        ]
    )
    assert parsed.scrutator_config == str(scrutator_cfg_path)

    gw = _gateway(parsed)
    assert "kb_projection" in gw.adapters
    assert isinstance(gw.adapters["kb_projection"], KBProjectionSearchAdapter)
    assert gw.adapters["kb_projection"].projector.namespace == "arcanada-books-kb"


def test_c1_6_scrutator_config_rejects_inline_secrets_and_unknown_keys(tmp_path: Path):
    cat = Catalog(tmp_path / "catalog.db")
    policy = FilePolicy(actors={})
    secrets = MemorySecrets({})

    bad_secret_cfg = tmp_path / "bad_secret.json"
    bad_secret_cfg.write_text(
        json.dumps(
            {
                "schema": SCRUTATOR_CONFIG_SCHEMA,
                "base_url": "https://scrutator.internal",
                "namespace": "arcanada-books-kb",
                "token": "raw-inline-secret",
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="inline secret"):
        load_scrutator_adapter_from_config(bad_secret_cfg, catalog=cat, policy=policy, secrets=secrets)

    bad_unknown_cfg = tmp_path / "bad_unknown.json"
    bad_unknown_cfg.write_text(
        json.dumps(
            {
                "schema": SCRUTATOR_CONFIG_SCHEMA,
                "base_url": "https://scrutator.internal",
                "namespace": "arcanada-books-kb",
                "bearer_secret_ref": "scrutator.reader",
                "unexpected_key": True,
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="unsupported keys"):
        load_scrutator_adapter_from_config(bad_unknown_cfg, catalog=cat, policy=policy, secrets=secrets)


# ---------------------------------------------------------------------------
# C1.7: Scrutator overlay generator + seed_admission + default-deny policy
# ---------------------------------------------------------------------------


def _ensure_programs_repo_for_test(tmp_path: Path) -> Path:
    sibling = REPO_ROOT.parent / "custodium-programs"
    if (
        (sibling / "programs/scrutator/scrutator.ingest_book_package/revisions/2/manifest.json").is_file()
        and (sibling / "programs/scrutator/scrutator.ingest_book_package/revisions/3/manifest.json").is_file()
        and (sibling / "programs/scrutator/scrutator.hybrid_graph_retrieve/revisions/3/manifest.json").is_file()
    ):
        return sibling
    # Self-contained fallback for CI environments where custodium-programs is not checked out beside custodium-arcana
    fake_repo = tmp_path / "custodium-programs"
    specs = [
        (
            "scrutator.ingest_book_package",
            "2",
            "write_reversible",
            ["scrutator.book_package.ingest/2", "scrutator.chunks.list/1"],
            {"max_calls": 12, "wall_time_ms": 180000, "memory_mib": 64, "max_output_bytes": 262144},
        ),
        (
            "scrutator.ingest_book_package",
            "3",
            "write_reversible",
            ["scrutator.book_package.ingest/2", "scrutator.chunks.list/2"],
            {"max_calls": 12, "wall_time_ms": 180000, "memory_mib": 64, "max_output_bytes": 262144},
        ),
        (
            "scrutator.ingest_book_package",
            "4",
            "write_reversible",
            ["scrutator.book_package.ingest/2", "scrutator.chunks.list/3"],
            {"max_calls": 30, "wall_time_ms": 180000, "memory_mib": 64, "max_output_bytes": 262144},
        ),
        (
            "scrutator.hybrid_graph_retrieve",
            "2",
            "read",
            ["scrutator.search/2", "scrutator.graph.traverse/1", "scrutator.fetch/1"],
            {"max_calls": 8, "wall_time_ms": 45000, "memory_mib": 64, "max_output_bytes": 1048576},
        ),
        (
            "scrutator.hybrid_graph_retrieve",
            "3",
            "read",
            ["scrutator.search/2", "scrutator.graph.traverse/1", "scrutator.fetch/1"],
            {"max_calls": 8, "wall_time_ms": 45000, "memory_mib": 64, "max_output_bytes": 1048576},
        ),
    ]
    for prog_id, rev, max_risk, deps, budgets in specs:
        pdir = fake_repo / "programs" / "scrutator" / prog_id / "revisions" / rev
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "step.js").write_text("function step(input, state) { return { result: { ok: true } }; }\n", encoding="utf-8")
        (pdir / "input.schema.json").write_text(
            json.dumps({"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object", "additionalProperties": False, "properties": {}}),
            encoding="utf-8",
        )
        (pdir / "output.schema.json").write_text(
            json.dumps({"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object", "additionalProperties": True}),
            encoding="utf-8",
        )
        (pdir / "manifest.json").write_text(
            json.dumps(
                {
                    "schema": "custodium.library-package/1",
                    "program_id": prog_id,
                    "revision": rev,
                    "title": f"Test {prog_id} r{rev}",
                    "purpose": f"Synthetic {prog_id} r{rev} for CI",
                    "entrypoint": "step.js",
                    "input_schema": "input.schema.json",
                    "output_schema": "output.schema.json",
                    "dependencies": [{"kind": "interface", "ref": r} for r in deps],
                    "effects": {"max_risk_class": max_risk},
                    "budgets": budgets,
                }
            ),
            encoding="utf-8",
        )
    return fake_repo


def test_c1_7_scrutator_overlay_generator_seed_admission_and_policy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import sys

    sys.path.insert(0, str(REPO_ROOT / "deploy"))
    import generate_scrutator_overlay as gen
    from custodium.seed_admission import apply as seed_apply

    programs_repo = _ensure_programs_repo_for_test(tmp_path)
    out1 = tmp_path / "overlay-1"
    out2 = tmp_path / "overlay-2"

    sum1 = gen.generate_scrutator_overlay(out1, programs_repo=programs_repo)
    sum2 = gen.generate_scrutator_overlay(out2, programs_repo=programs_repo)

    # 1. Deterministic SHA-256 digests across runs
    assert sum1 == sum2
    assert sum1["operations_count"] == 14
    assert sum1["interfaces_count"] == 10
    assert sum1["programs_count"] == 6

    # 2. Verify all 14 direct-call operations & strict schemas + declarative reconcile on writes
    card = json.loads((out1 / "seed" / "projects" / "scrutator.json").read_text(encoding="utf-8"))
    assert card["schema_version"] == "custodium.project/1"
    assert card["project_id"] == "scrutator"
    assert card["namespace"] == "arcanada"
    op_ids = {op["operation_id"] for op in card["operations"]}
    assert op_ids == {
        "scrutator.search",
        "scrutator.fetch",
        "scrutator.graph.traverse",
        "scrutator.edges.list",
        "scrutator.chunks.list",
        "scrutator.navigate.outline",
        "scrutator.navigate.section",
        "scrutator.ltm.graph",
        "scrutator.stats",
        "scrutator.book_package.ingest",
        "scrutator.book_package.ingest_counted",
        "scrutator.index.batch",
        "scrutator.edges.create",
        "scrutator.index.delete",
    }
    for op in card["operations"]:
        ex = op["exec"]
        assert ex["direct_call"] is True
        assert ex["input_schema"]["additionalProperties"] is False
        cfg = ex["adapter"]["config"]
        assert cfg["base_url"] == "http://host.docker.internal:8310"
        assert cfg["timeout_s"] > 0
        assert cfg["max_response_bytes"] > 0
        if ex["risk_class"] == "write_reversible":
            assert "reconcile" in cfg
            assert cfg["reconcile"]["items_path"] == ""
            assert ex["required_capabilities"] == [gen.BOOKS_INGEST_CAPABILITY]

    # 2b. Verify scrutator.fetch matches Scrutator FetchRequest (extra="forbid") and chunks.list accepts top-level array
    ops_by_id = {op["operation_id"]: op for op in card["operations"]}
    fetch_op = ops_by_id["scrutator.fetch"]
    assert fetch_op["exec"]["adapter"]["config"]["body_fields"] == ["by", "id", "range", "include"]
    assert set(fetch_op["exec"]["input_schema"]["properties"].keys()) == {"by", "id", "range", "include"}
    assert fetch_op["exec"]["input_schema"]["required"] == ["by", "id"]
    fetch_iface = json.loads((out1 / "seed" / "interfaces" / "scrutator.fetch.json").read_text(encoding="utf-8"))
    assert fetch_iface["input_schema"] == fetch_op["exec"]["input_schema"]

    from custodium.schemas import closed_validator

    chunks_out_validator = closed_validator(ops_by_id["scrutator.chunks.list"]["exec"]["output_schema"])
    assert list(
        chunks_out_validator.iter_errors(
            [
                {
                    "chunk_id": "11111111-1111-1111-1111-111111111111",
                    "chunk_index": 0,
                    "source_path": "books/a.md",
                    "source_type": "md",
                    "content_preview": "Hello",
                    "metadata": {"package_id": "pkg-1"},
                }
            ]
        )
    ) == []

    # 3. Verify secrets-map.json has all 4 Scrutator secret refs
    smap = json.loads((out1 / "secrets-map.json").read_text(encoding="utf-8"))
    assert set(smap.keys()) == {
        "scrutator.reader",
        "scrutator.feeder",
        "scrutator.ltm_writer",
        "scrutator.rollback",
    }

    # 4. Fail-closed seed_admission without private-mesh allowlist, passes with allowlist
    monkeypatch.delenv(PRIVATE_MESH_ALLOWLIST_ENV, raising=False)
    with pytest.raises(CustodiumError):
        seed_apply(Catalog(tmp_path / "cat-denied.db"), out1 / "seed")

    monkeypatch.setenv(PRIVATE_MESH_ALLOWLIST_ENV, "host.docker.internal:8310")
    cat = Catalog(tmp_path / "cat-ok.db")
    applied = seed_apply(cat, out1 / "seed")
    assert applied["status"] == "applied"
    assert len(cat.operations(["scrutator"])) == 14
    assert cat.program("scrutator.ingest_book_package", "2") is not None
    assert cat.program("scrutator.ingest_book_package", "3") is not None
    assert cat.program("scrutator.ingest_book_package", "4") is not None
    assert cat.program("scrutator.ingest_book_package", "5") is not None
    assert cat.program("scrutator.hybrid_graph_retrieve", "2") is not None
    assert cat.program("scrutator.hybrid_graph_retrieve", "3") is not None

    # 4a. Verify scrutator.chunks.list/1 & /2 immutable + scrutator.chunks.list/3 with include_metadata=bool & limit<=2000
    chunks_op = ops_by_id["scrutator.chunks.list"]
    assert chunks_op["version"] == "3"
    assert chunks_op["exec"]["implements"] == "scrutator.chunks.list/3"
    assert chunks_op["exec"]["input_schema"]["properties"]["include_content"] == {"type": "boolean"}
    assert chunks_op["exec"]["input_schema"]["properties"]["include_metadata"] == {"type": "boolean"}
    assert chunks_op["exec"]["input_schema"]["properties"]["limit"]["maximum"] == 2000
    assert chunks_op["exec"]["adapter"]["config"]["query"]["include_content"] == "include_content"
    assert chunks_op["exec"]["adapter"]["config"]["query"]["include_metadata"] == "include_metadata"
    chunks_v1 = json.loads((out1 / "seed" / "interfaces" / "scrutator.chunks.list.json").read_text(encoding="utf-8"))
    chunks_v2 = json.loads((out1 / "seed" / "interfaces" / "scrutator.chunks.list.v2.json").read_text(encoding="utf-8"))
    chunks_v3 = json.loads((out1 / "seed" / "interfaces" / "scrutator.chunks.list.v3.json").read_text(encoding="utf-8"))
    assert chunks_v1["interface_id"] == "scrutator.chunks.list/1"
    assert "include_content" not in chunks_v1["input_schema"]["properties"]
    assert "include_metadata" not in chunks_v1["input_schema"]["properties"]
    assert chunks_v1["input_schema"]["properties"]["limit"]["maximum"] == 500
    assert chunks_v2["interface_id"] == "scrutator.chunks.list/2"
    assert chunks_v2["input_schema"]["properties"]["include_content"] == {"type": "boolean"}
    assert "include_metadata" not in chunks_v2["input_schema"]["properties"]
    assert chunks_v2["input_schema"]["properties"]["limit"]["maximum"] == 500
    assert chunks_v3["interface_id"] == "scrutator.chunks.list/3"
    assert chunks_v3["input_schema"]["properties"]["include_metadata"] == {"type": "boolean"}
    assert chunks_v3["input_schema"]["properties"]["limit"]["maximum"] == 2000

    # 4b. Verify KC2 s4 provenance/rights/quality fields on ingest and search schemas
    search_op = ops_by_id["scrutator.search"]
    assert {"include_damaged", "exclude_restricted_verbatim"} <= set(search_op["exec"]["input_schema"]["properties"])
    assert {"include_damaged", "exclude_restricted_verbatim"} <= set(search_op["exec"]["adapter"]["config"]["body_fields"])

    ingest_op = ops_by_id["scrutator.book_package.ingest"]
    manifest_props = set(ingest_op["exec"]["input_schema"]["properties"]["manifest"]["properties"])
    assert {
        "repository",
        "source_commit",
        "relative_path",
        "revision_id",
        "byte_digest",
        "semantic_content_digest",
        "generation_id",
        "kc2_admission",
        "semantics_status",
        "extraction_status",
        "quality_status",
        "damage_place_count",
        "package_status",
        "rights_license_class",
        "publishable_layers",
        "integrity_status",
        "objects_only",
    } <= manifest_props
    assert "objects_only" in ingest_op["exec"]["input_schema"]["properties"]
    assert "objects_only" in ingest_op["exec"]["adapter"]["config"]["body_fields"]
    kc2_item_fields = {"origin", "presented_as_author", "status", "qualifiers", "conditions", "facets"}
    assert kc2_item_fields <= set(ingest_op["exec"]["input_schema"]["properties"]["objects"]["items"]["properties"])
    assert kc2_item_fields <= set(ingest_op["exec"]["input_schema"]["properties"]["relations"]["items"]["properties"])

    # 5. Default-deny policy enforcement
    pol = FilePolicy.load(out1 / "policy" / "prod-policy.json")
    reader = Actor(actor_id="Arcana-SWE", namespace="arcanada")
    kb_bench = Actor(actor_id="kb-bench-local", namespace="arcanada")
    kc_brain = Actor(actor_id="KC-Brain", namespace="knowledge-collective")
    kc_swe = Actor(actor_id="KC-SWE", namespace="knowledge-collective")
    feeder = Actor(actor_id="kb-feeder", namespace="arcanada")
    stranger = Actor(actor_id="unknown", namespace="other")

    for ro_actor in (reader, kc_brain):
        assert pol.allows(ro_actor, "scrutator", "read") is True
        assert pol.allows(ro_actor, "scrutator", "write_reversible", [gen.BOOKS_INGEST_CAPABILITY]) is False
        assert pol.allows_program(ro_actor, "scrutator.hybrid_graph_retrieve") is True
        assert pol.allows_program(ro_actor, "scrutator.ingest_book_package") is False

    # Retired KC-SWE must have zero Scrutator grants (DEVIL #16980)
    assert pol.allows(kc_swe, "scrutator", "read") is False
    assert pol.allows(kc_swe, "scrutator", "write_reversible", [gen.BOOKS_INGEST_CAPABILITY]) is False
    assert pol.allows_program(kc_swe, "scrutator.ingest_book_package") is False

    # Law 5 dedicated bench principal (Founder Direct Order Law 2 2026-12-21T17:49Z) & kb-feeder:
    # Scrutator read + write_reversible + ingest capability, ZERO non-Scrutator grants
    for writer in (feeder, kb_bench):
        assert pol.allows(writer, "scrutator", "read") is True
        assert pol.allows(writer, "scrutator", "write_reversible", [gen.BOOKS_INGEST_CAPABILITY]) is True
        assert pol.allows_program(writer, "scrutator.hybrid_graph_retrieve") is True
        assert pol.allows_program(writer, "scrutator.ingest_book_package") is True
        assert pol.visible_projects(writer) == {"scrutator"}

    assert pol.allows(stranger, "scrutator", "read") is False
    assert pol.allows_program(stranger, "scrutator.hybrid_graph_retrieve") is False


# ---------------------------------------------------------------------------
# OAuth2 client_credentials token-caching resolver in EnvSecrets
# ---------------------------------------------------------------------------


def test_env_secrets_oauth2_client_credentials_caches_and_refreshes(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("TEST_SCRUTATOR_READER_SECRET", "s3cr3t:val")
    monkeypatch.setenv("TEST_STATIC_FEEDER", "static-feeder-tok")
    monkeypatch.setenv(
        OAUTH_CLIENT_CREDENTIALS_ENV,
        json.dumps(
            {
                "scrutator.reader": {
                    "token_url": "https://auth.example.test/oidc/token",
                    "client_id": "arcana-agent-kb-reader",
                    "resource": "urn:arcanada:scrutator:ltm",
                    "scope": "kb:ltm.read",
                    "refresh_margin_s": 30,
                }
            }
        ),
    )

    now = [1000.0]
    calls: list[tuple[str, str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, str(request.url), request.content.decode("utf-8")))
        assert request.headers["authorization"].startswith("Basic ")
        idx = len(calls)
        return httpx.Response(200, json={"access_token": f"jwt-token-{idx}", "token_type": "Bearer", "expires_in": 300})

    secrets = EnvSecrets(
        {"scrutator.reader": "TEST_SCRUTATOR_READER_SECRET", "scrutator.feeder": "TEST_STATIC_FEEDER"},
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
        clock=lambda: now[0],
    )

    # Static secret unaffected
    assert secrets.resolve("scrutator.feeder") == "static-feeder-tok"
    assert len(calls) == 0

    # First OAuth resolve fetches jwt-token-1
    assert secrets.resolve("scrutator.reader") == "jwt-token-1"
    assert len(calls) == 1
    assert "grant_type=client_credentials" in calls[0][2]
    assert "scope=kb%3Altm.read" in calls[0][2]
    assert "resource=urn%3Aarcanada%3Ascrutator%3Altm" in calls[0][2]

    # Within TTL - margin (1000 + 269 < 1270) -> cached, no second HTTP call
    now[0] = 1269.0
    assert secrets.resolve("scrutator.reader") == "jwt-token-1"
    assert len(calls) == 1

    # At refresh boundary (1270.0) -> refreshes to jwt-token-2
    now[0] = 1270.0
    assert secrets.resolve("scrutator.reader") == "jwt-token-2"
    assert len(calls) == 2


def test_env_secrets_oauth2_client_credentials_fail_closed(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("TEST_READER_SECRET", "super-secret-value")

    # Non-HTTPS token_url refused at init
    with pytest.raises(ValueError, match="https://"):
        EnvSecrets(
            {"scrutator.reader": "TEST_READER_SECRET"},
            oauth_client_credentials={
                "scrutator.reader": {
                    "token_url": "http://auth.example.test/oidc/token",
                    "client_id": "reader",
                    "scope": "kb:ltm.read",
                }
            },
        )

    # HTTP 401 from token endpoint fails closed with KeyError and never leaks client_secret
    secrets_401 = EnvSecrets(
        {"scrutator.reader": "TEST_READER_SECRET"},
        oauth_client_credentials={
            "scrutator.reader": {
                "token_url": "https://auth.example.test/oidc/token",
                "client_id": "reader",
                "scope": "kb:ltm.read",
            }
        },
        http_client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(401, json={"error": "invalid_client"}))),
    )
    with pytest.raises(KeyError) as exc:
        secrets_401.resolve("scrutator.reader")
    assert "super-secret-value" not in str(exc.value)


# ---------------------------------------------------------------------------
# DEVIL #17040 P1-P4 hardening for EnvSecrets OAuth2 client_credentials
# ---------------------------------------------------------------------------


def test_devil_17040_p1_oauth2_rejects_redirects_without_following(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("TEST_READER_SECRET", "s3cr3t-no-redirect")
    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        if request.url.host == "auth.example.test":
            return httpx.Response(302, headers={"Location": "https://attacker.example/steal-basic"})
        return httpx.Response(200, json={"access_token": "should-never-reach", "token_type": "Bearer", "expires_in": 300})

    # Even if an injected client has follow_redirects=True, _exchange_client_credentials forces follow_redirects=False
    injected_client = httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=True)
    secrets = EnvSecrets(
        {"scrutator.reader": "TEST_READER_SECRET"},
        oauth_client_credentials={
            "scrutator.reader": {
                "token_url": "https://auth.example.test/oidc/token",
                "client_id": "reader",
                "scope": "kb:ltm.read",
            }
        },
        http_client=injected_client,
    )
    with pytest.raises(KeyError, match="status 302"):
        secrets.resolve("scrutator.reader")
    assert seen_urls == ["https://auth.example.test/oidc/token"]


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://auth.example.test/oidc/token",
        "https:///oidc/token",
        "https://user:pass@auth.example.test/oidc/token",
        "https://user@auth.example.test/oidc/token",
        "https://@auth.example.test/oidc/token",
        "https://auth.example.test/oidc/token#frag",
        "https://auth.example.test/oidc/token#",
    ],
)
def test_devil_17040_p2_oauth2_rejects_malformed_userinfo_or_fragment_token_url(bad_url: str):
    with pytest.raises(ValueError):
        EnvSecrets(
            {"scrutator.reader": "TEST_READER_SECRET"},
            oauth_client_credentials={
                "scrutator.reader": {
                    "token_url": bad_url,
                    "client_id": "reader",
                    "scope": "kb:ltm.read",
                }
            },
        )


def test_devil_17040_p3_oauth2_enforces_finite_numbers_and_expires_in_cap(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("TEST_READER_SECRET", "s3cr3t-finite")

    for bad_val in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            EnvSecrets(
                {"scrutator.reader": "TEST_READER_SECRET"},
                oauth_client_credentials={
                    "scrutator.reader": {
                        "token_url": "https://auth.example.test/oidc/token",
                        "client_id": "reader",
                        "scope": "kb:ltm.read",
                        "refresh_margin_s": bad_val,
                    }
                },
            )
        with pytest.raises(ValueError):
            EnvSecrets(
                {"scrutator.reader": "TEST_READER_SECRET"},
                oauth_client_credentials={
                    "scrutator.reader": {
                        "token_url": "https://auth.example.test/oidc/token",
                        "client_id": "reader",
                        "scope": "kb:ltm.read",
                        "timeout_s": bad_val,
                    }
                },
            )

    for bad_expires in (0, -10, 86401, float("nan"), float("inf"), True):
        body = (
            '{"access_token":"tok","token_type":"Bearer","expires_in":NaN}'
            if isinstance(bad_expires, float) and bad_expires != bad_expires
            else '{"access_token":"tok","token_type":"Bearer","expires_in":Infinity}'
            if bad_expires == float("inf")
            else json.dumps({"access_token": "tok", "token_type": "Bearer", "expires_in": bad_expires})
        )
        secrets = EnvSecrets(
            {"scrutator.reader": "TEST_READER_SECRET"},
            oauth_client_credentials={
                "scrutator.reader": {
                    "token_url": "https://auth.example.test/oidc/token",
                    "client_id": "reader",
                    "scope": "kb:ltm.read",
                }
            },
            http_client=httpx.Client(
                transport=httpx.MockTransport(lambda r, b=body: httpx.Response(200, content=b.encode("utf-8")))
            ),
        )
        with pytest.raises(KeyError, match="expires_in"):
            secrets.resolve("scrutator.reader")

    # Boundary: expires_in == 86400 is accepted
    secrets_ok = EnvSecrets(
        {"scrutator.reader": "TEST_READER_SECRET"},
        oauth_client_credentials={
            "scrutator.reader": {
                "token_url": "https://auth.example.test/oidc/token",
                "client_id": "reader",
                "scope": "kb:ltm.read",
            }
        },
        http_client=httpx.Client(
            transport=httpx.MockTransport(
                lambda r: httpx.Response(200, json={"access_token": "jwt-max-ttl", "token_type": "Bearer", "expires_in": 86400})
            )
        ),
    )
    assert secrets_ok.resolve("scrutator.reader") == "jwt-max-ttl"


def test_devil_17040_p4_oauth2_bounds_body_size_and_verifies_token_type(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("TEST_READER_SECRET", "s3cr3t-p4")

    # >64 KiB body rejected before JSON parse
    oversized = b'{"access_token":"' + (b"a" * (64 * 1024)) + b'","token_type":"Bearer","expires_in":300}'
    assert len(oversized) > 64 * 1024
    secrets_big = EnvSecrets(
        {"scrutator.reader": "TEST_READER_SECRET"},
        oauth_client_credentials={
            "scrutator.reader": {
                "token_url": "https://auth.example.test/oidc/token",
                "client_id": "reader",
                "scope": "kb:ltm.read",
            }
        },
        http_client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=oversized))),
    )
    with pytest.raises(KeyError, match="exceeded"):
        secrets_big.resolve("scrutator.reader")

    # Unsupported token_type rejected
    for bad_type in ("MAC", "Basic", "", 123):
        secrets_bad_type = EnvSecrets(
            {"scrutator.reader": "TEST_READER_SECRET"},
            oauth_client_credentials={
                "scrutator.reader": {
                    "token_url": "https://auth.example.test/oidc/token",
                    "client_id": "reader",
                    "scope": "kb:ltm.read",
                }
            },
            http_client=httpx.Client(
                transport=httpx.MockTransport(
                    lambda r, bt=bad_type: httpx.Response(
                        200, json={"access_token": "jwt-1", "token_type": bt, "expires_in": 300}
                    )
                )
            ),
        )
        with pytest.raises(KeyError, match="token_type"):
            secrets_bad_type.resolve("scrutator.reader")

    # Case-insensitive "bearer" and omitted token_type accepted
    for good_payload in (
        {"access_token": "jwt-lower", "token_type": "bearer", "expires_in": 300},
        {"access_token": "jwt-upper", "token_type": "BEARER", "expires_in": 300},
        {"access_token": "jwt-omitted", "expires_in": 300},
    ):
        secrets_good = EnvSecrets(
            {"scrutator.reader": "TEST_READER_SECRET"},
            oauth_client_credentials={
                "scrutator.reader": {
                    "token_url": "https://auth.example.test/oidc/token",
                    "client_id": "reader",
                    "scope": "kb:ltm.read",
                }
            },
            http_client=httpx.Client(
                transport=httpx.MockTransport(lambda r, p=good_payload: httpx.Response(200, json=p))
            ),
        )
        assert secrets_good.resolve("scrutator.reader") == good_payload["access_token"]


def test_devil_hc367_overlay_auth_separation_ci_gate(tmp_path: Path):
    import subprocess
    import sys

    script = REPO_ROOT / "scripts" / "check_overlay_auth_separation.py"
    assert script.is_file(), f"missing CI gate script: {script}"

    workflow = (REPO_ROOT / ".github" / "workflows" / "production.yml").read_text(encoding="utf-8")
    assert "scripts/check_overlay_auth_separation.py" in workflow

    repo = tmp_path / "repo"
    repo.mkdir()

    def _git(*args: str) -> None:
        subprocess.run(
            ["git", "-C", str(repo), *args],
            check=True,
            capture_output=True,
            text=True,
        )

    def _commit(files: dict[str, str], msg: str) -> None:
        for rel, content in files.items():
            path = repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
            _git("add", rel)
        _git("-c", "commit.gpgsign=false", "commit", "-m", msg)

    def _run_gate(*extra_args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-I", "-B", str(script), "--root", str(repo), *extra_args],
            capture_output=True,
            text=True,
            check=False,
        )

    _git("init")
    _git("config", "user.name", "Test")
    _git("config", "user.email", "test@example.test")
    _commit({"README.md": "init\n"}, "init")

    # 1. Auth-only commit (custodium/ports.py) -> PASS
    _commit({"custodium/ports.py": "# auth change 1\n"}, "auth-only ports")
    res_ports = _run_gate("--commit", "HEAD")
    assert res_ports.returncode == 0, res_ports.stderr

    # 2. Auth-only commit (custodium/adapters.py) -> PASS
    _commit({"custodium/adapters.py": "# adapter change 1\n"}, "auth-only adapters")
    res_adapters = _run_gate("--commit", "HEAD")
    assert res_adapters.returncode == 0, res_adapters.stderr

    # 3. Overlay-only commit (deploy/ADMITTED-OVERLAY.json) -> PASS
    _commit({"deploy/ADMITTED-OVERLAY.json": '{"version": 1}\n'}, "overlay-only")
    res_overlay = _run_gate("--commit", "HEAD")
    assert res_overlay.returncode == 0, res_overlay.stderr

    # 4. Combined commit (custodium/ports.py + deploy/ADMITTED-OVERLAY.json) -> FAIL
    _commit(
        {
            "custodium/ports.py": "# auth change 2\n",
            "deploy/ADMITTED-OVERLAY.json": '{"version": 2}\n',
        },
        "combined ports and overlay",
    )
    res_combined_ports = _run_gate("--commit", "HEAD")
    assert res_combined_ports.returncode != 0
    assert "custodium/ports.py" in res_combined_ports.stderr
    assert "deploy/ADMITTED-OVERLAY.json" in res_combined_ports.stderr

    # 5. Combined commit (custodium/adapters.py + deploy/ADMITTED-OVERLAY.json) -> FAIL
    _commit(
        {
            "custodium/adapters.py": "# adapter change 2\n",
            "deploy/ADMITTED-OVERLAY.json": '{"version": 3}\n',
        },
        "combined adapters and overlay",
    )
    res_combined_adapters = _run_gate("--commit", "HEAD")
    assert res_combined_adapters.returncode != 0
    assert "custodium/adapters.py" in res_combined_adapters.stderr
    assert "deploy/ADMITTED-OVERLAY.json" in res_combined_adapters.stderr

    # 6. Fail-closed on invalid commit ref
    res_bad_ref = _run_gate("--commit", "nonexistent-ref-0000")
    assert res_bad_ref.returncode != 0



