"""KB-01 authoritative-source qualification suite (Custodium-Brain C166 / Work-Item f9983804).

Exercises the strict 3-tool Custodium MCP surface (`custodium.search`, `custodium.describe`,
`custodium.execute`) over a served FastMCP/Starlette app against a faithful local Scrutator
v0.3.0 HTTP stub seeded with the real authoritative `Projects/Custodium Arcana/README.md`
(7795 bytes, sha256:b8ff220053067e0c098b1cc68625350f5980994878d791fa0bca32ee82129167) plus an
unaffected control document.

Proves all 4 frozen KB-01 criteria deterministically without touching
`dev-tools/kb-feeder/config/kc2-store/` and without minting any new grant or credential:
  1. Registered project/operation/program projection + exact authoritative search/fetch.
  2. Actual source change + generation/content_hash increment without stale cache bleed.
  3. Stale/revoked selective refresh + unaffected control (with 0 upstream calls on revoked principal).
  4. Bounded unavailable / missed-event fallback (HTTP 503, timeout, malformed response) with
     structured Custodium error, bounded retries/latency, and zero partial/corrupted content leak.
"""

from __future__ import annotations

import hashlib
import time
import urllib.parse
from pathlib import Path
from typing import Any

import httpx
import pytest

from custodium import PROFILE, TOOL_NAMES
from custodium.auth_arcana_port import AuthArcanaAuthPort
from custodium.catalog import LIFECYCLE_MANAGE_SCOPE, Catalog, LifecycleAuthority
from custodium.errors import (
    NOT_FOUND,
    UNAVAILABLE,
    CustodiumError,
)
from custodium.gateway import Gateway
from custodium.kb_projector import (
    KB_PUBLISH_SCOPE,
    KB_SEARCH_INTERFACE_ID,
    KBProjectionSearchAdapter,
    KBProjector,
    KnowledgeReferenceStore,
    ScrutatorV03Client,
    SearchIndexUnavailableError,
    _LoopbackScrutatorServer,
    _ServedMcpFixture,
    compute_scrutator_content_hash,
    compute_scrutator_doc_id,
    compute_scrutator_index_snapshot_id,
    load_kb_projection_lookup_r2,
)
from custodium.ports import CallContext, FilePolicy, MemorySecrets

AUTHORITATIVE_SOURCE_PATH = "Projects/Custodium Arcana/README.md"
AUTHORITATIVE_EXPECTED_SHA256 = "b8ff220053067e0c098b1cc68625350f5980994878d791fa0bca32ee82129167"
AUTHORITATIVE_EXPECTED_BYTES = 7795

CONTROL_SOURCE_PATH = "Projects/Custodium Arcana/CONTROL.md"
CONTROL_CONTENT = (
    "# Custodium Control Document\n\n"
    "Unaffected control document for KB-01 selective refresh and revocation isolation.\n"
    "Control token: kb01-unaffected-control-doc.\n"
)

NS_PRIMARY = "custodium-arcana"
NS_CONTROL = "custodium-control"

DOCS_SEARCH_INTERFACE = "kb.authoritative.search/1"
DOCS_FETCH_INTERFACE = "kb.authoritative.fetch/1"


def _authoritative_readme_path() -> Path:
    """Locate the real authoritative `Projects/Custodium Arcana/README.md`."""
    candidates = [
        Path("/home/dev/arcanada/Projects/Custodium Arcana/README.md"),
        Path(__file__).resolve().parents[3] / "Custodium Arcana" / "README.md",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    pytest.fail(f"Authoritative README not found in any expected location: {candidates}")


def _load_authoritative_readme() -> tuple[bytes, str, str]:
    """Read authoritative README and assert its exact frozen byte length and SHA-256."""
    path = _authoritative_readme_path()
    raw = path.read_bytes()
    assert len(raw) == AUTHORITATIVE_EXPECTED_BYTES, (
        f"Expected {AUTHORITATIVE_EXPECTED_BYTES} bytes, got {len(raw)}"
    )
    sha_hex = hashlib.sha256(raw).hexdigest()
    assert sha_hex == AUTHORITATIVE_EXPECTED_SHA256, (
        f"Expected sha256 {AUTHORITATIVE_EXPECTED_SHA256}, got {sha_hex}"
    )
    text = raw.decode("utf-8")
    assert compute_scrutator_content_hash(text) == f"sha256:{AUTHORITATIVE_EXPECTED_SHA256}"
    return raw, text, sha_hex


def _pub_authority(subject: str = "kb01-curator") -> LifecycleAuthority:
    return LifecycleAuthority(
        subject=subject,
        scopes=(KB_PUBLISH_SCOPE, LIFECYCLE_MANAGE_SCOPE),
        verified=True,
        revoked=False,
    )


class _FaultInjectableScrutatorServer(_LoopbackScrutatorServer):
    """Faithful Scrutator v0.3.0 loopback server with deterministic fault injection.

    Supports:
    - ``mode = None``: normal Scrutator v0.3.0 behavior.
    - ``mode = "http_503"``: returns HTTP 503 Service Unavailable on /v1/search and /v1/fetch.
    - ``mode = "timeout"``: sleeps ``delay_s`` before responding on /v1/search and /v1/fetch.
    - ``mode = "malformed_json"``: returns 200 OK with truncated JSON containing a sentinel
      that must NEVER leak to callers.
    - ``mode = "malformed_shape"``: returns 200 OK with a JSON list instead of object.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._fault_mode: str | None = None
        self._fault_delay_s: float = 0.0
        self.fault_hits: int = 0

    def set_fault(self, mode: str | None, *, delay_s: float = 0.0) -> None:
        with self._lock:
            self._fault_mode = mode
            self._fault_delay_s = float(delay_s)

    def __enter__(self) -> "_FaultInjectableScrutatorServer":
        super().__enter__()
        assert self._srv is not None
        base_handler_cls = self._srv.RequestHandlerClass
        outer = self

        class FaultHandler(base_handler_cls):  # type: ignore[misc,valid-type]
            def do_POST(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path in ("/v1/search", "/v1/fetch"):
                    with outer._lock:
                        mode = outer._fault_mode
                        delay_s = outer._fault_delay_s
                    if mode is not None:
                        self._record("POST")
                        with outer._lock:
                            outer.fault_hits += 1
                        if mode == "http_503":
                            self._send_json(503, {"detail": "scrutator upstream unavailable"})
                            return
                        if mode == "timeout":
                            time.sleep(delay_s)
                            try:
                                self._send_json(200, {"results": [], "total": 0, "query": "late"})
                            except (BrokenPipeError, ConnectionResetError):
                                pass
                            return
                        if mode == "malformed_json":
                            corrupt = b'{"results": [{"content": "CORRUPTED-PARTIAL-LEAK-DO-NOT-RETURN'
                            self.send_response(200)
                            self.send_header("Content-Type", "application/json")
                            self.send_header("Content-Length", str(len(corrupt)))
                            self.end_headers()
                            self.wfile.write(corrupt)
                            return
                        if mode == "malformed_shape":
                            bad_shape = b'[{"content": "WRONG-SHAPE-LEAK-DO-NOT-RETURN"}]'
                            self.send_response(200)
                            self.send_header("Content-Type", "application/json")
                            self.send_header("Content-Length", str(len(bad_shape)))
                            self.end_headers()
                            self.wfile.write(bad_shape)
                            return
                super().do_POST()

        self._srv.RequestHandlerClass = FaultHandler
        return self


class _AuthoritativeScrutatorAdapter:
    """Custodium Gateway adapter wrapping ScrutatorV03Client for authoritative search/fetch.

    Enforces:
    - Strict fail-closed conversion of SearchIndexUnavailableError -> CustodiumError(UNAVAILABLE).
    - Exact metadata surfacing (source_path, raw hex content_hash, scrutator content_hash,
      index_snapshot_id, indexed_at, generation).
    - Non-authorizing guarantee: admitted_for_execution is ALWAYS False.
    """

    def __init__(
        self,
        *,
        client: ScrutatorV03Client,
        projector_by_ns: dict[str, KBProjector],
    ) -> None:
        self._client = client
        self._projector_by_ns = projector_by_ns
        self.calls: int = 0

    def invoke(self, operation: dict[str, Any], args: dict[str, Any], ctx: CallContext) -> dict[str, Any]:
        self.calls += 1
        op_id = operation["operation_id"]
        ns = str(args.get("namespace") or ctx.actor.namespace)
        if ns != ctx.actor.namespace:
            raise CustodiumError(NOT_FOUND, "namespace not visible to caller")

        proj = self._projector_by_ns.get(ns)
        gen_info = proj.current_generation() if proj is not None else {"generation": "", "snapshot_digest": ""}

        try:
            if op_id == "docs.search":
                resp = self._client.search_raw(
                    query=str(args["query"]),
                    namespace=ns,
                    limit=int(args.get("limit", 10)),
                )
                hits = []
                for h in resp.results:
                    raw_hex = h.content_hash.removeprefix("sha256:")
                    hits.append(
                        {
                            "source_id": h.source_id,
                            "source_path": h.source_path,
                            "content_hash": raw_hex,
                            "scrutator_content_hash": h.content_hash,
                            "namespace": h.namespace,
                            "score": h.score,
                            "admitted_for_execution": False,
                        }
                    )
                return {
                    "namespace": ns,
                    "generation": gen_info["generation"],
                    "snapshot_digest": gen_info["snapshot_digest"],
                    "hits": hits,
                    "total": len(hits),
                }

            if op_id == "docs.fetch":
                source_path = str(args["source_path"])
                doc_id = compute_scrutator_doc_id(ns, source_path)
                fetched = self._client.fetch_document(
                    by="source_id",
                    doc_id=doc_id,
                    range_spec="full",
                    expected_namespace=ns,
                    expected_path=source_path,
                )
                if fetched is None:
                    raise CustodiumError(NOT_FOUND, f"document not found: {source_path}")
                raw_hex = fetched.content_hash.removeprefix("sha256:")
                return {
                    "source_id": fetched.source_id,
                    "source_path": fetched.path,
                    "namespace": fetched.namespace,
                    "content_hash": raw_hex,
                    "scrutator_content_hash": fetched.content_hash,
                    "content_bytes": len(fetched.content.encode("utf-8")),
                    "content_exact": fetched.content_exact,
                    "index_snapshot_id": fetched.index_snapshot_id,
                    "indexed_at": fetched.indexed_at,
                    "generation": gen_info["generation"],
                    "snapshot_digest": gen_info["snapshot_digest"],
                    "admitted_for_execution": False,
                }
        except SearchIndexUnavailableError as exc:
            raise CustodiumError(UNAVAILABLE, f"scrutator upstream failed closed: {exc}") from None

        raise CustodiumError(NOT_FOUND, f"unsupported operation: {op_id}")

    def reconcile(self, operation: dict[str, Any], args: dict[str, Any], ctx: CallContext) -> tuple[bool, Any]:
        return (False, None)


def _register_fixture_catalog(
    cat: Catalog,
    refs_primary: KnowledgeReferenceStore,
    refs_control: KnowledgeReferenceStore,
    *,
    readme_sha_hex: str,
    control_sha_hex: str,
    pub_auth: LifecycleAuthority,
) -> None:
    open_obj = {"type": "object"}
    for iface_id in (KB_SEARCH_INTERFACE_ID, DOCS_SEARCH_INTERFACE, DOCS_FETCH_INTERFACE):
        cat.register_interface(
            {
                "interface_id": iface_id,
                "risk_class": "read",
                "idempotency": "read_only",
                "input_schema": open_obj,
                "output_schema": open_obj,
            }
        )

    # Primary namespace projects: projection search (strict + bounded fallback) and authoritative docs
    cat.register_project(
        {
            "namespace": NS_PRIMARY,
            "project_id": "kb-search",
            "title": "KB Projection Search (Strict)",
            "purpose": "Strict fail-closed KB-01 projection search over Scrutator",
            "owner": "team-custodium",
            "visibility": "workspace",
            "operations": [
                {
                    "operation_id": "search",
                    "version": "1",
                    "doc": {"title": "KB Search Strict", "purpose": "Strict projection search"},
                    "exec": {
                        "implements": KB_SEARCH_INTERFACE_ID,
                        "risk_class": "read",
                        "idempotency": "read_only",
                        "input_schema": open_obj,
                        "output_schema": open_obj,
                        "adapter": {"kind": "kb_projection", "config": {"fallback_mode": "stale_unavailable"}},
                    },
                }
            ],
        }
    )
    cat.register_project(
        {
            "namespace": NS_PRIMARY,
            "project_id": "kb-search-fallback",
            "title": "KB Projection Search (Bounded Authoritative Fallback)",
            "purpose": "Bounded authoritative fallback KB-01 projection search",
            "owner": "team-custodium",
            "visibility": "workspace",
            "operations": [
                {
                    "operation_id": "search",
                    "version": "1",
                    "doc": {"title": "KB Search Fallback", "purpose": "Bounded fallback projection search"},
                    "exec": {
                        "implements": KB_SEARCH_INTERFACE_ID,
                        "risk_class": "read",
                        "idempotency": "read_only",
                        "input_schema": open_obj,
                        "output_schema": open_obj,
                        "adapter": {
                            "kind": "kb_projection",
                            "config": {"fallback_mode": "bounded_authoritative", "fallback_max_records": 10},
                        },
                    },
                }
            ],
        }
    )
    cat.register_project(
        {
            "namespace": NS_PRIMARY,
            "project_id": "kb-authoritative",
            "title": "Custodium Authoritative KB Reader",
            "purpose": "Authorized search and fetch against indexed Custodium authoritative documents",
            "owner": "team-custodium",
            "visibility": "workspace",
            "operations": [
                {
                    "operation_id": "docs.search",
                    "version": "1",
                    "doc": {
                        "title": "Search Authoritative Docs",
                        "purpose": "Search authoritative documents in Scrutator",
                        "tags": ["kb01", "scrutator", "authoritative"],
                    },
                    "exec": {
                        "implements": DOCS_SEARCH_INTERFACE,
                        "risk_class": "read",
                        "idempotency": "read_only",
                        "direct_call": True,
                        "input_schema": open_obj,
                        "output_schema": open_obj,
                        "adapter": {"kind": "scrutator_docs", "config": {}},
                    },
                },
                {
                    "operation_id": "docs.fetch",
                    "version": "1",
                    "doc": {
                        "title": "Fetch Authoritative Doc",
                        "purpose": "Fetch exact authoritative document metadata and content hash from Scrutator",
                        "tags": ["kb01", "scrutator", "authoritative"],
                    },
                    "exec": {
                        "implements": DOCS_FETCH_INTERFACE,
                        "risk_class": "read",
                        "idempotency": "read_only",
                        "direct_call": True,
                        "input_schema": open_obj,
                        "output_schema": open_obj,
                        "adapter": {"kind": "scrutator_docs", "config": {}},
                    },
                },
            ],
        }
    )

    # Unaffected control namespace project
    cat.register_project(
        {
            "namespace": NS_CONTROL,
            "project_id": "kb-control-docs",
            "title": "Unaffected Control KB Reader",
            "purpose": "Control document reader unaffected by primary namespace changes or revocations",
            "owner": "team-control",
            "visibility": "workspace",
            "operations": [
                {
                    "operation_id": "docs.search",
                    "version": "1",
                    "doc": {"title": "Control Docs Search", "purpose": "Search control documents"},
                    "exec": {
                        "implements": DOCS_SEARCH_INTERFACE,
                        "risk_class": "read",
                        "idempotency": "read_only",
                        "direct_call": True,
                        "input_schema": open_obj,
                        "output_schema": open_obj,
                        "adapter": {"kind": "scrutator_docs", "config": {}},
                    },
                },
                {
                    "operation_id": "docs.fetch",
                    "version": "1",
                    "doc": {"title": "Control Docs Fetch", "purpose": "Fetch control document"},
                    "exec": {
                        "implements": DOCS_FETCH_INTERFACE,
                        "risk_class": "read",
                        "idempotency": "read_only",
                        "direct_call": True,
                        "input_schema": open_obj,
                        "output_schema": open_obj,
                        "adapter": {"kind": "scrutator_docs", "config": {}},
                    },
                },
                {
                    "operation_id": "search",
                    "version": "1",
                    "doc": {"title": "Control Projection Search", "purpose": "Search control projection"},
                    "exec": {
                        "implements": KB_SEARCH_INTERFACE_ID,
                        "risk_class": "read",
                        "idempotency": "read_only",
                        "input_schema": open_obj,
                        "output_schema": open_obj,
                        "adapter": {"kind": "kb_projection_control", "config": {"fallback_mode": "stale_unavailable"}},
                    },
                },
            ],
        }
    )

    kb_manifest, kb_source, _ = load_kb_projection_lookup_r2()
    cat.register_program(kb_manifest, kb_source)

    # Publish authoritative reference & control reference
    refs_primary.publish(
        reference_id="custodium.readme.authoritative",
        namespace=NS_PRIMARY,
        project_id="kb-authoritative",
        revision="1",
        title="Custodium Arcana Authoritative README",
        purpose="Authoritative Custodium Arcana README indexed for KB-01 qualification",
        owner="team-custodium",
        visibility="workspace",
        source_system="scrutator",
        source_uri=AUTHORITATIVE_SOURCE_PATH,
        content_digest=f"sha256:{readme_sha_hex}",
        authority=pub_auth,
        tags=["custodium", "readme", "authoritative", "kb-01"],
        depends_on_project_id="kb-authoritative",
    )
    refs_control.publish(
        reference_id="custodium.control.doc",
        namespace=NS_CONTROL,
        project_id="kb-control-docs",
        revision="1",
        title="Custodium KB-01 Control Document",
        purpose="Unaffected control reference for revocation and staleness isolation",
        owner="team-control",
        visibility="workspace",
        source_system="scrutator",
        source_uri=CONTROL_SOURCE_PATH,
        content_digest=f"sha256:{control_sha_hex}",
        authority=pub_auth,
        tags=["control", "kb-01"],
        depends_on_project_id="kb-control-docs",
    )


def _direct_call_request(
    *,
    project_id: str,
    operation_id: str,
    arguments: dict[str, Any],
    contract_digest: str,
    operation_version: str = "1",
    request_id: str = "kb01-req-1",
    trace_id: str = "kb01-trace-1",
) -> dict[str, Any]:
    return {
        "capability_request": {
            "schema_version": "1",
            "request_id": request_id,
            "operation_id": operation_id,
            "operation_version": operation_version,
            "contract_digest": contract_digest,
            "context": {
                "project_id": project_id,
                "environment": "test",
                "purpose": "kb01 authoritative qualification",
            },
            "input": arguments,
            "mandate_ref": None,
            "trace_id": trace_id,
        }
    }


def test_kb01_authoritative_qualification_all_four_criteria_over_strict_3_tool_surface(tmp_path: Path):
    """End-to-end KB-01 qualification against the real authoritative Custodium README.

    Exercises all 4 frozen KB-01 criteria over the strict 3-tool MCP surface
    (`custodium.search`, `custodium.describe`, `custodium.execute`) backed by a faithful
    local Scrutator v0.3.0 HTTP server.
    """
    _, readme_v1_text, readme_v1_sha = _load_authoritative_readme()
    control_sha = hashlib.sha256(CONTROL_CONTENT.encode("utf-8")).hexdigest()

    bearer_tok = "synthetic-kb01-auth-reader"
    feeder_tok = "synthetic-kb01-auth-feeder"
    rollback_tok = "synthetic-kb01-auth-rollback"
    pub_auth = _pub_authority()

    cat = Catalog(tmp_path / "kb01_auth.db")
    refs = KnowledgeReferenceStore()
    refs_control = KnowledgeReferenceStore()
    _register_fixture_catalog(
        cat,
        refs,
        refs_control,
        readme_sha_hex=readme_v1_sha,
        control_sha_hex=control_sha,
        pub_auth=pub_auth,
    )

    secrets = MemorySecrets(
        {
            "scrutator_bearer": bearer_tok,
            "scrutator_feeder": feeder_tok,
            "scrutator_rollback": rollback_tok,
        }
    )

    with _FaultInjectableScrutatorServer(
        bearer_tok,
        feeder_token=feeder_tok,
        rollback_token=rollback_tok,
        content_exact=True,
    ) as scrutator_srv:
        with ScrutatorV03Client(
            scrutator_srv.base_url,
            secrets=secrets,
            bearer_secret_ref="scrutator_bearer",
            feeder_secret_ref="scrutator_feeder",
            rollback_secret_ref="scrutator_rollback",
            write_mode="feeder",
            timeout_s=0.25,
        ) as scrutator_client:
            # Seed the real authoritative Custodium README + unaffected control doc via POST /v1/index
            seed_auth = scrutator_client.index_document(
                content=readme_v1_text,
                source_path=AUTHORITATIVE_SOURCE_PATH,
                namespace=NS_PRIMARY,
                project="kb-authoritative",
                source_type="markdown",
            )
            assert seed_auth.source_path == AUTHORITATIVE_SOURCE_PATH
            assert seed_auth.content_hash == f"sha256:{AUTHORITATIVE_EXPECTED_SHA256}"

            seed_ctrl = scrutator_client.index_document(
                content=CONTROL_CONTENT,
                source_path=CONTROL_SOURCE_PATH,
                namespace=NS_CONTROL,
                project="kb-control-docs",
                source_type="markdown",
            )
            assert seed_ctrl.source_path == CONTROL_SOURCE_PATH
            assert seed_ctrl.content_hash == f"sha256:{control_sha}"

            # Project both namespaces into Scrutator
            proj_primary = KBProjector(cat, scrutator_client, namespace=NS_PRIMARY, references=refs)
            proj_control = KBProjector(cat, scrutator_client, namespace=NS_CONTROL, references=refs_control)
            rcpt_v1 = proj_primary.sync(full=True)
            rcpt_ctrl = proj_control.sync(full=True)
            assert rcpt_v1.readback_verified is True
            assert rcpt_ctrl.readback_verified is True

            # Wire AuthArcanaAuthPort + Policy + Gateway + Served 3-tool MCP
            auth = AuthArcanaAuthPort(default_namespace=NS_PRIMARY)
            tok_primary = "synthetic-mcp-primary-reader"
            tok_revoked = "synthetic-mcp-revoked-reader"
            tok_control = "synthetic-mcp-control-reader"
            auth.register_binding(tok_primary, actor_id="reader-primary", namespace=NS_PRIMARY)
            auth.register_binding(tok_revoked, actor_id="reader-revoked", namespace=NS_PRIMARY)
            auth.register_binding(tok_control, actor_id="reader-control", namespace=NS_CONTROL)

            policy = auth.wrap_policy(
                FilePolicy(
                    actors={
                        f"{NS_PRIMARY}/reader-primary": {
                            "projects": {
                                "kb-search": ["read"],
                                "kb-search-fallback": ["read"],
                                "kb-authoritative": ["read"],
                            },
                            "programs": ["kb.projection.lookup"],
                        },
                        f"{NS_PRIMARY}/reader-revoked": {
                            "projects": {
                                "kb-search": ["read"],
                                "kb-authoritative": ["read"],
                            },
                            "programs": ["kb.projection.lookup"],
                        },
                        f"{NS_CONTROL}/reader-control": {
                            "projects": {"kb-control-docs": ["read"]},
                            "programs": ["kb.projection.lookup"],
                        },
                    }
                )
            )

            adapter_primary = KBProjectionSearchAdapter(
                catalog=cat,
                policy=policy,
                index=scrutator_client,
                projector=proj_primary,
                references=refs,
            )
            adapter_control = KBProjectionSearchAdapter(
                catalog=cat,
                policy=policy,
                index=scrutator_client,
                projector=proj_control,
                references=refs_control,
            )
            docs_adapter = _AuthoritativeScrutatorAdapter(
                client=scrutator_client,
                projector_by_ns={NS_PRIMARY: proj_primary, NS_CONTROL: proj_control},
            )
            gw = Gateway(
                cat,
                policy,
                MemorySecrets({}),
                {
                    "kb_projection": adapter_primary,
                    "kb_projection_control": adapter_control,
                    "scrutator_docs": docs_adapter,
                },
            )

            with _ServedMcpFixture(gw, auth) as mcp_srv:
                # ---------------------------------------------------------------
                # Verify strict 3-tool MCP surface
                # ---------------------------------------------------------------
                tools = mcp_srv.list_tools(tok_primary)
                assert tools == sorted(TOOL_NAMES)
                assert len(tools) == 3

                # ---------------------------------------------------------------
                # CRITERION 1: Registered project/operation/program projection +
                # exact authoritative search & fetch via the 3-tool surface
                # ---------------------------------------------------------------
                is_err, search_caps = mcp_srv.call_tool(
                    tok_primary,
                    "custodium.search",
                    {"query": "authoritative", "limit": 10},
                )
                assert not is_err
                found_ids = {c["id"] for c in search_caps["discovery"]["candidates"]}
                assert "kb-authoritative:docs.search" in found_ids
                assert "kb-authoritative:docs.fetch" in found_ids

                is_err, desc_search = mcp_srv.call_tool(
                    tok_primary, "custodium.describe", {"id": "kb-authoritative:docs.search"}
                )
                assert not is_err
                search_digest = desc_search["object"]["contract_digest"]

                is_err, desc_fetch = mcp_srv.call_tool(
                    tok_primary, "custodium.describe", {"id": "kb-authoritative:docs.fetch"}
                )
                assert not is_err
                fetch_digest = desc_fetch["object"]["contract_digest"]

                is_err, desc_ctrl_fetch = mcp_srv.call_tool(
                    tok_control, "custodium.describe", {"id": "kb-control-docs:docs.fetch"}
                )
                assert not is_err
                ctrl_fetch_digest = desc_ctrl_fetch["object"]["contract_digest"]

                # Projection lookup proves project/operation/program/reference are projected
                is_err, proj_v1 = mcp_srv.call_tool(
                    tok_primary,
                    "custodium.execute",
                    {
                        "program_id": "kb.projection.lookup",
                        "arguments": {
                            "project_id": "kb-search",
                            "namespace": NS_PRIMARY,
                            "query": "*",
                            "limit": 20,
                        },
                    },
                )
                assert not is_err
                assert proj_v1["result"]["status"] == "ok"
                assert proj_v1["result"]["generation"] == rcpt_v1.generation
                projected_kinds = {r["kind"] for r in proj_v1["result"]["records"]}
                assert projected_kinds == {"project", "operation", "program", "reference"}
                assert all(r["admitted_for_execution"] is False for r in proj_v1["result"]["records"])
                ref_recs_v1 = [
                    r for r in proj_v1["result"]["records"] if r["id"] == "reference:custodium.readme.authoritative"
                ]
                assert len(ref_recs_v1) == 1
                assert ref_recs_v1[0]["revision"] == "1"

                # Authorized search + fetch of the real authoritative README via 3-tool surface
                is_err, auth_search_v1 = mcp_srv.call_tool(
                    tok_primary,
                    "custodium.execute",
                    _direct_call_request(
                        project_id="kb-authoritative",
                        operation_id="docs.search",
                        arguments={"namespace": NS_PRIMARY, "query": AUTHORITATIVE_SOURCE_PATH, "limit": 5},
                        contract_digest=search_digest,
                    ),
                )
                assert not is_err
                search_hits_v1 = auth_search_v1["result"]["hits"]
                matching_v1 = [h for h in search_hits_v1 if h["source_path"] == AUTHORITATIVE_SOURCE_PATH]
                assert len(matching_v1) == 1
                assert matching_v1[0]["content_hash"] == AUTHORITATIVE_EXPECTED_SHA256
                assert matching_v1[0]["admitted_for_execution"] is False
                assert auth_search_v1["result"]["generation"] == rcpt_v1.generation

                is_err, auth_fetch_v1 = mcp_srv.call_tool(
                    tok_primary,
                    "custodium.execute",
                    _direct_call_request(
                        project_id="kb-authoritative",
                        operation_id="docs.fetch",
                        arguments={"namespace": NS_PRIMARY, "source_path": AUTHORITATIVE_SOURCE_PATH},
                        contract_digest=fetch_digest,
                    ),
                )
                assert not is_err
                f1 = auth_fetch_v1["result"]
                assert f1["source_path"] == AUTHORITATIVE_SOURCE_PATH
                assert f1["content_hash"] == AUTHORITATIVE_EXPECTED_SHA256
                assert f1["scrutator_content_hash"] == f"sha256:{AUTHORITATIVE_EXPECTED_SHA256}"
                assert f1["content_bytes"] == AUTHORITATIVE_EXPECTED_BYTES
                assert f1["content_exact"] is True
                assert f1["generation"] == rcpt_v1.generation
                assert f1["snapshot_digest"] == rcpt_v1.snapshot_digest
                assert f1["index_snapshot_id"] == compute_scrutator_index_snapshot_id(
                    f1["source_id"], f1["indexed_at"]
                )
                assert f1["admitted_for_execution"] is False

                # ---------------------------------------------------------------
                # CRITERION 2: Actual source change + generation increment without
                # stale cache bleed
                # ---------------------------------------------------------------
                readme_v2_text = readme_v1_text + "\n\n<!-- kb01-c166-v2-source-update -->\n"
                readme_v2_sha = hashlib.sha256(readme_v2_text.encode("utf-8")).hexdigest()
                assert readme_v2_sha != AUTHORITATIVE_EXPECTED_SHA256

                scrutator_client.index_document(
                    content=readme_v2_text,
                    source_path=AUTHORITATIVE_SOURCE_PATH,
                    namespace=NS_PRIMARY,
                    project="kb-authoritative",
                    source_type="markdown",
                )
                refs.publish(
                    reference_id="custodium.readme.authoritative",
                    namespace=NS_PRIMARY,
                    project_id="kb-authoritative",
                    revision="2",
                    title="Custodium Arcana Authoritative README (v2)",
                    purpose="Updated authoritative Custodium Arcana README for KB-01 v2 generation check",
                    owner="team-custodium",
                    visibility="workspace",
                    source_system="scrutator",
                    source_uri=AUTHORITATIVE_SOURCE_PATH,
                    content_digest=f"sha256:{readme_v2_sha}",
                    authority=pub_auth,
                    tags=["custodium", "readme", "authoritative", "kb-01", "v2"],
                    depends_on_project_id="kb-authoritative",
                )
                rcpt_v2 = proj_primary.sync()
                assert rcpt_v2.readback_verified is True
                assert rcpt_v2.generation != rcpt_v1.generation
                assert rcpt_v2.ref_seq > rcpt_v1.ref_seq

                is_err, proj_v2 = mcp_srv.call_tool(
                    tok_primary,
                    "custodium.execute",
                    {
                        "program_id": "kb.projection.lookup",
                        "arguments": {
                            "project_id": "kb-search",
                            "namespace": NS_PRIMARY,
                            "query": "custodium.readme.authoritative",
                            "kind": "reference",
                            "limit": 5,
                        },
                    },
                )
                assert not is_err
                assert proj_v2["result"]["status"] == "ok"
                assert proj_v2["result"]["generation"] == rcpt_v2.generation
                assert proj_v2["result"]["generation"] != rcpt_v1.generation
                assert [r["revision"] for r in proj_v2["result"]["records"]] == ["2"]

                is_err, auth_search_v2 = mcp_srv.call_tool(
                    tok_primary,
                    "custodium.execute",
                    _direct_call_request(
                        project_id="kb-authoritative",
                        operation_id="docs.search",
                        arguments={"namespace": NS_PRIMARY, "query": AUTHORITATIVE_SOURCE_PATH, "limit": 5},
                        contract_digest=search_digest,
                    ),
                )
                assert not is_err
                matching_v2 = [
                    h for h in auth_search_v2["result"]["hits"] if h["source_path"] == AUTHORITATIVE_SOURCE_PATH
                ]
                assert len(matching_v2) == 1
                assert matching_v2[0]["content_hash"] == readme_v2_sha
                assert matching_v2[0]["content_hash"] != AUTHORITATIVE_EXPECTED_SHA256
                assert auth_search_v2["result"]["generation"] == rcpt_v2.generation

                is_err, auth_fetch_v2 = mcp_srv.call_tool(
                    tok_primary,
                    "custodium.execute",
                    _direct_call_request(
                        project_id="kb-authoritative",
                        operation_id="docs.fetch",
                        arguments={"namespace": NS_PRIMARY, "source_path": AUTHORITATIVE_SOURCE_PATH},
                        contract_digest=fetch_digest,
                    ),
                )
                assert not is_err
                f2 = auth_fetch_v2["result"]
                assert f2["source_id"] == f1["source_id"]
                assert f2["source_path"] == AUTHORITATIVE_SOURCE_PATH
                assert f2["content_hash"] == readme_v2_sha
                assert f2["content_hash"] != f1["content_hash"]
                assert f2["generation"] == rcpt_v2.generation
                assert f2["generation"] != f1["generation"]
                assert f2["index_snapshot_id"] != f1["index_snapshot_id"]
                assert f2["admitted_for_execution"] is False

                # ---------------------------------------------------------------
                # CRITERION 3: Stale/revoked selective refresh + unaffected control
                # (with 0 upstream Scrutator calls on revoked principal)
                # ---------------------------------------------------------------
                auth.revoke(f"{NS_PRIMARY}/reader-revoked")
                upstream_before_revoked = len(scrutator_srv.requests_seen)
                adapter_calls_before_revoked = docs_adapter.calls

                revoked_resp = httpx.post(
                    f"{mcp_srv.base_url}/mcp",
                    json={
                        "jsonrpc": "2.0",
                        "id": 99,
                        "method": "tools/call",
                        "params": {
                            "name": "custodium.execute",
                            "arguments": _direct_call_request(
                                project_id="kb-authoritative",
                                operation_id="docs.fetch",
                                arguments={"namespace": NS_PRIMARY, "source_path": AUTHORITATIVE_SOURCE_PATH},
                                contract_digest=fetch_digest,
                            ),
                        },
                    },
                    headers={"Authorization": f"Bearer {tok_revoked}"},
                    timeout=5.0,
                )
                assert revoked_resp.status_code == 401
                assert len(scrutator_srv.requests_seen) == upstream_before_revoked
                assert docs_adapter.calls == adapter_calls_before_revoked

                # Mark primary namespace stale via an un-synced authoritative lifecycle revocation
                stale_ref_doc = scrutator_client.get_document(NS_PRIMARY, "reference:custodium.readme.authoritative")
                assert stale_ref_doc is not None

                refs.apply_lifecycle(
                    "custodium.readme.authoritative",
                    action="revoke",
                    event_seq=1,
                    authority=pub_auth,
                    reason="kb01 selective revocation test",
                )
                # Before sync: primary namespace index is stale -> strict lookup returns stale_unavailable
                is_err, stale_primary = mcp_srv.call_tool(
                    tok_primary,
                    "custodium.execute",
                    {
                        "program_id": "kb.projection.lookup",
                        "arguments": {
                            "project_id": "kb-search",
                            "namespace": NS_PRIMARY,
                            "query": "custodium.readme.authoritative",
                            "kind": "reference",
                            "limit": 5,
                        },
                    },
                )
                assert not is_err
                assert stale_primary["result"]["status"] == "stale_unavailable"
                assert stale_primary["result"]["records"] == []

                # Selective refresh of primary namespace removes revoked ref; even if poisoned, live guard blocks it
                rcpt_v3 = proj_primary.sync()
                assert rcpt_v3.readback_verified is True
                poisoned_ref = dict(stale_ref_doc)
                poisoned_ref["catalog_generation"] = rcpt_v3.generation
                poisoned_ref["revoked"] = False
                poisoned_ref["state"] = "active"
                scrutator_srv.inject_stale_projection_document(NS_PRIMARY, poisoned_ref)

                blocked_before = adapter_primary.telemetry["blocked_stale_hits"]
                is_err, after_rev_lookup = mcp_srv.call_tool(
                    tok_primary,
                    "custodium.execute",
                    {
                        "program_id": "kb.projection.lookup",
                        "arguments": {
                            "project_id": "kb-search",
                            "namespace": NS_PRIMARY,
                            "query": "custodium.readme.authoritative",
                            "kind": "reference",
                            "limit": 5,
                        },
                    },
                )
                assert not is_err
                assert after_rev_lookup["result"]["status"] == "ok"
                assert after_rev_lookup["result"]["records"] == []
                assert adapter_primary.telemetry["blocked_stale_hits"] > blocked_before

                # Unaffected control document & control projection remain readable and intact
                is_err, ctrl_fetch = mcp_srv.call_tool(
                    tok_control,
                    "custodium.execute",
                    _direct_call_request(
                        project_id="kb-control-docs",
                        operation_id="docs.fetch",
                        arguments={"namespace": NS_CONTROL, "source_path": CONTROL_SOURCE_PATH},
                        contract_digest=ctrl_fetch_digest,
                    ),
                )
                assert not is_err
                cf = ctrl_fetch["result"]
                assert cf["source_path"] == CONTROL_SOURCE_PATH
                assert cf["content_hash"] == control_sha
                assert cf["content_exact"] is True
                assert cf["generation"] == rcpt_ctrl.generation
                assert cf["admitted_for_execution"] is False

                is_err, ctrl_proj = mcp_srv.call_tool(
                    tok_control,
                    "custodium.execute",
                    {
                        "program_id": "kb.projection.lookup",
                        "arguments": {
                            "project_id": "kb-control-docs",
                            "namespace": NS_CONTROL,
                            "query": "custodium.control.doc",
                            "kind": "reference",
                            "limit": 5,
                        },
                    },
                )
                assert not is_err
                assert ctrl_proj["result"]["status"] == "ok"
                assert [r["id"] for r in ctrl_proj["result"]["records"]] == ["reference:custodium.control.doc"]
                assert ctrl_proj["result"]["records"][0]["admitted_for_execution"] is False

                # ---------------------------------------------------------------
                # CRITERION 4: Bounded unavailable / missed-event fallback
                # (HTTP 503, timeout, malformed response) -> structured Custodium
                # error, bounded retries/latency, zero partial/corrupted content leak
                # ---------------------------------------------------------------
                fault_cases = [
                    ("http_503", 0.0, "503"),
                    ("timeout", 0.6, "Timeout"),
                    ("malformed_json", 0.0, "malformed JSON"),
                    ("malformed_shape", 0.0, "non-object JSON"),
                ]
                for mode, delay_s, expected_msg_fragment in fault_cases:
                    scrutator_srv.set_fault(mode, delay_s=delay_s)
                    hits_before = scrutator_srv.fault_hits
                    t0 = time.monotonic()
                    is_err, err_payload = mcp_srv.call_tool(
                        tok_primary,
                        "custodium.execute",
                        _direct_call_request(
                            project_id="kb-authoritative",
                            operation_id="docs.fetch",
                            arguments={"namespace": NS_PRIMARY, "source_path": AUTHORITATIVE_SOURCE_PATH},
                            contract_digest=fetch_digest,
                        ),
                    )
                    elapsed = time.monotonic() - t0
                    hits_delta = scrutator_srv.fault_hits - hits_before

                    assert is_err is True, f"Expected fail-closed error for {mode}"
                    assert err_payload["profile"] == PROFILE
                    assert err_payload["error"]["code"] == UNAVAILABLE
                    assert expected_msg_fragment.lower() in err_payload["error"]["message"].lower()
                    # Zero retry amplification: exactly 1 upstream attempt
                    assert hits_delta == 1, f"Expected 1 bounded attempt for {mode}, got {hits_delta}"
                    # Bounded latency
                    assert elapsed < 1.5, f"Exceeded latency bound for {mode}: {elapsed:.3f}s"
                    # Zero partial / corrupted content leak
                    serialized = str(err_payload)
                    assert "CORRUPTED-PARTIAL-LEAK" not in serialized
                    assert "WRONG-SHAPE-LEAK" not in serialized

                    # Projection lookup in strict mode returns explicit stale_unavailable with empty records
                    is_err_strict, strict_outage = mcp_srv.call_tool(
                        tok_primary,
                        "custodium.execute",
                        {
                            "program_id": "kb.projection.lookup",
                            "arguments": {
                                "project_id": "kb-search",
                                "namespace": NS_PRIMARY,
                                "query": "kb-authoritative",
                                "limit": 5,
                            },
                        },
                    )
                    assert not is_err_strict
                    assert strict_outage["result"]["status"] == "stale_unavailable"
                    assert strict_outage["result"]["records"] == []
                    assert "CORRUPTED-PARTIAL-LEAK" not in str(strict_outage)
                    assert "WRONG-SHAPE-LEAK" not in str(strict_outage)

                    # Projection lookup in declared bounded_authoritative mode falls back safely
                    is_err_fb, fb_outage = mcp_srv.call_tool(
                        tok_primary,
                        "custodium.execute",
                        {
                            "program_id": "kb.projection.lookup",
                            "arguments": {
                                "project_id": "kb-search-fallback",
                                "namespace": NS_PRIMARY,
                                "query": "kb-authoritative",
                                "limit": 5,
                            },
                        },
                    )
                    assert not is_err_fb
                    assert fb_outage["result"]["status"] == "ok"
                    assert len(fb_outage["result"]["records"]) >= 1
                    assert all(r["admitted_for_execution"] is False for r in fb_outage["result"]["records"])
                    assert "CORRUPTED-PARTIAL-LEAK" not in str(fb_outage)
                    assert "WRONG-SHAPE-LEAK" not in str(fb_outage)

                scrutator_srv.set_fault(None)


def test_kb01_authoritative_readme_integrity_and_scrutator_ids():
    """Verify the frozen authoritative Custodium README bytes, SHA-256, and Scrutator IDs."""
    raw, text, sha_hex = _load_authoritative_readme()
    assert len(raw) == AUTHORITATIVE_EXPECTED_BYTES == 7795
    assert sha_hex == AUTHORITATIVE_EXPECTED_SHA256
    assert compute_scrutator_content_hash(text) == f"sha256:{AUTHORITATIVE_EXPECTED_SHA256}"
    doc_id = compute_scrutator_doc_id(NS_PRIMARY, AUTHORITATIVE_SOURCE_PATH)
    assert len(doc_id) == 16
    assert doc_id == compute_scrutator_doc_id(NS_PRIMARY, AUTHORITATIVE_SOURCE_PATH)


def test_kb01_authoritative_search_fault_modes_fail_closed_with_bounded_latency(tmp_path: Path):
    """Verify docs.search fails closed on Scrutator 503, timeout, and malformed JSON with 0 retries."""
    _, readme_text, readme_sha = _load_authoritative_readme()
    control_sha = hashlib.sha256(CONTROL_CONTENT.encode("utf-8")).hexdigest()
    bearer_tok = "synthetic-kb01-search-fault-reader"
    feeder_tok = "synthetic-kb01-search-fault-feeder"
    pub_auth = _pub_authority()

    cat = Catalog(tmp_path / "kb01_search_fault.db")
    refs = KnowledgeReferenceStore()
    refs_ctrl = KnowledgeReferenceStore()
    _register_fixture_catalog(
        cat,
        refs,
        refs_ctrl,
        readme_sha_hex=readme_sha,
        control_sha_hex=control_sha,
        pub_auth=pub_auth,
    )
    secrets = MemorySecrets({"b": bearer_tok, "f": feeder_tok})

    with _FaultInjectableScrutatorServer(bearer_tok, feeder_token=feeder_tok) as srv:
        with ScrutatorV03Client(
            srv.base_url,
            secrets=secrets,
            bearer_secret_ref="b",
            feeder_secret_ref="f",
            write_mode="feeder",
            timeout_s=0.25,
        ) as client:
            client.index_document(
                content=readme_text,
                source_path=AUTHORITATIVE_SOURCE_PATH,
                namespace=NS_PRIMARY,
                project="kb-authoritative",
                source_type="markdown",
            )
            proj = KBProjector(cat, client, namespace=NS_PRIMARY, references=refs)
            auth = AuthArcanaAuthPort(default_namespace=NS_PRIMARY)
            tok = "synthetic-mcp-fault-search-reader"
            auth.register_binding(tok, actor_id="fault-reader", namespace=NS_PRIMARY)
            policy = auth.wrap_policy(
                FilePolicy(
                    actors={
                        f"{NS_PRIMARY}/fault-reader": {
                            "projects": {"kb-authoritative": ["read"]},
                            "programs": [],
                        }
                    }
                )
            )
            docs_adapter = _AuthoritativeScrutatorAdapter(client=client, projector_by_ns={NS_PRIMARY: proj})
            gw = Gateway(cat, policy, MemorySecrets({}), {"scrutator_docs": docs_adapter})

            with _ServedMcpFixture(gw, auth) as mcp_srv:
                is_err, desc = mcp_srv.call_tool(tok, "custodium.describe", {"id": "kb-authoritative:docs.search"})
                assert not is_err
                digest_str = desc["object"]["contract_digest"]

                for mode, delay_s, expected_frag in (
                    ("http_503", 0.0, "503"),
                    ("timeout", 0.6, "Timeout"),
                    ("malformed_json", 0.0, "malformed JSON"),
                    ("malformed_shape", 0.0, "non-object JSON"),
                ):
                    srv.set_fault(mode, delay_s=delay_s)
                    before = srv.fault_hits
                    t0 = time.monotonic()
                    is_err, payload = mcp_srv.call_tool(
                        tok,
                        "custodium.execute",
                        _direct_call_request(
                            project_id="kb-authoritative",
                            operation_id="docs.search",
                            arguments={"namespace": NS_PRIMARY, "query": "Custodium", "limit": 5},
                            contract_digest=digest_str,
                        ),
                    )
                    elapsed = time.monotonic() - t0
                    assert is_err is True
                    assert payload["profile"] == PROFILE
                    assert payload["error"]["code"] == UNAVAILABLE
                    assert expected_frag.lower() in payload["error"]["message"].lower()
                    assert srv.fault_hits - before == 1
                    assert elapsed < 1.5
                    assert "CORRUPTED-PARTIAL-LEAK" not in str(payload)
                    assert "WRONG-SHAPE-LEAK" not in str(payload)
                srv.set_fault(None)

