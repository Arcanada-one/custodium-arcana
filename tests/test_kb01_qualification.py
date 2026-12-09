"""KB-01 qualification tests: Registry -> Scrutator/Search Projection & Stale-Index Safety.

Exercises all four frozen C137 KB-01 criteria (KB-01-1..4) end-to-end over a served 3-tool
MCP /mcp app (create_app + AuthArcanaAuthPort), plus focused unit/security controls for
KnowledgeReferenceStore, KBProjector, KBAuthorityGuard, KBProjectionSearchAdapter,
HttpScrutatorIndexClient, and the CLI receipt emitter.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from custodium import PROFILE, TOOL_NAMES
from custodium.auth_arcana_port import AuthArcanaAuthPort
from custodium.catalog import LIFECYCLE_MANAGE_SCOPE, Catalog, LifecycleAuthority
from custodium.digest import digest_bytes
from custodium.errors import (
    AUTHZ_DENIED,
    INCOMPATIBLE_OPERATION,
    INVALID_REQUEST,
    NOT_FOUND,
    STALE_CONTRACT,
    UNAVAILABLE,
    CustodiumError,
)
from custodium.gateway import Gateway
from custodium.kb_projector import (
    KB_PROJECTION_DOC_SCHEMA,
    KB_PUBLISH_SCOPE,
    KB_QUAL_RECEIPT_SCHEMA,
    KB_SEARCH_INTERFACE_ID,
    KB_WORK_ITEM_ID,
    NOT_MEASURED,
    HttpScrutatorIndexClient,
    InMemorySearchIndexClient,
    KBAuthorityGuard,
    KBProjectionSearchAdapter,
    KBProjector,
    KnowledgeReferenceStore,
    ScrutatorV03Client,
    SearchIndexUnavailableError,
    _LoopbackScrutatorServer,
    _ServedMcpFixture,
    build_projection_document,
    compute_scrutator_content_hash,
    compute_scrutator_doc_id,
    compute_scrutator_index_snapshot_id,
    load_kb_projection_lookup_r2,
    projection_doc_source_path,
    run_kb01_qualification,
)
from custodium.ports import Actor, CallContext, FilePolicy, MemorySecrets


def _pub_authority(subject: str = "kb-curator") -> LifecycleAuthority:
    return LifecycleAuthority(
        subject=subject,
        scopes=(KB_PUBLISH_SCOPE, LIFECYCLE_MANAGE_SCOPE),
        verified=True,
        revoked=False,
    )


def test_projection_document_forbids_execution_admission_and_invalid_enums():
    with pytest.raises(ValueError, match="execution rights"):
        build_projection_document(
            doc_id="operation:p:o",
            kind="operation",
            namespace="ns",
            project_id="p",
            revision="1",
            owner="team",
            visibility="workspace",
            catalog_generation="kb-gen-1-0-deadbeef",
            catalog_seq=1,
            ref_seq=0,
            snapshot_digest="sha256:" + "0" * 64,
            provenance={"source_kind": "custodium.catalog.operation"},
            title="Op",
            purpose="Test",
            admitted_for_execution=True,
        )

    with pytest.raises(ValueError, match="invalid projection kind"):
        build_projection_document(
            doc_id="secret:x",
            kind="credential",
            namespace="ns",
            revision="1",
            owner="team",
            visibility="scoped",
            catalog_generation="kb-gen-1-0-deadbeef",
            catalog_seq=1,
            ref_seq=0,
            snapshot_digest="sha256:" + "0" * 64,
            provenance={},
            title="Bad",
            purpose="Bad",
        )

    doc = build_projection_document(
        doc_id="reference:talomnia.note-1",
        kind="reference",
        namespace="ns",
        project_id="p",
        revision="1",
        owner="team-kb",
        visibility="scoped",
        catalog_generation="kb-gen-1-1-abcdef01",
        catalog_seq=1,
        ref_seq=1,
        snapshot_digest="sha256:" + "1" * 64,
        provenance={"source_kind": "talomnia.knowledge_reference", "source_uri": "talomnia://note/1"},
        title="Note 1",
        purpose="Knowledge reference",
    )
    assert doc["schema"] == KB_PROJECTION_DOC_SCHEMA
    assert doc["admitted_for_execution"] is False


def test_knowledge_reference_store_enforces_authority_immutability_and_monotonic_lifecycle():
    refs = KnowledgeReferenceStore()
    good_auth = _pub_authority()
    bad_scope = LifecycleAuthority(subject="wrong", scopes=("other:scope",), verified=True)
    revoked_auth = LifecycleAuthority(subject="revoked", scopes=(KB_PUBLISH_SCOPE,), verified=True, revoked=True)
    expired_auth = LifecycleAuthority(
        subject="expired",
        scopes=(KB_PUBLISH_SCOPE,),
        verified=True,
        expires_at="2020-01-01T00:00:00Z",
    )

    for bad in (None, bad_scope, revoked_auth, expired_auth):
        with pytest.raises(CustodiumError) as ei:
            refs.publish(
                reference_id="talomnia.denied",
                namespace="kb-test",
                revision="1",
                title="Denied",
                purpose="Denied",
                owner="team",
                visibility="workspace",
                source_uri="talomnia://denied",
                content_digest=digest_bytes(b"denied"),
                authority=bad,
            )
        assert ei.value.code == AUTHZ_DENIED
    assert refs.current_seq() == 0

    first = refs.publish(
        reference_id="talomnia.doc",
        namespace="kb-test",
        project_id="proj-1",
        revision="1",
        title="Doc v1",
        purpose="Initial",
        owner="team-a",
        visibility="workspace",
        source_uri="talomnia://doc/v1",
        content_digest=digest_bytes(b"v1"),
        authority=good_auth,
    )
    assert first["changed"] is True and first["ref_seq"] == 1

    # Idempotent replay at same revision
    replay = refs.publish(
        reference_id="talomnia.doc",
        namespace="kb-test",
        project_id="proj-1",
        revision="1",
        title="Doc v1",
        purpose="Initial",
        owner="team-a",
        visibility="workspace",
        source_uri="talomnia://doc/v1",
        content_digest=digest_bytes(b"v1"),
        authority=good_auth,
    )
    assert replay["changed"] is False and refs.current_seq() == 1

    # Conflicting payload at same revision refused
    with pytest.raises(CustodiumError) as ei_conf:
        refs.publish(
            reference_id="talomnia.doc",
            namespace="kb-test",
            project_id="proj-1",
            revision="1",
            title="Tampered v1",
            purpose="Tampered",
            owner="team-a",
            visibility="workspace",
            source_uri="talomnia://doc/v1",
            content_digest=digest_bytes(b"tampered"),
            authority=good_auth,
        )
    assert ei_conf.value.code == INVALID_REQUEST

    # Monotonic lifecycle: archive -> duplicate converges -> stale seq refused -> newer restore succeeds
    arch = refs.apply_lifecycle("talomnia.doc", action="archive", event_seq=1, authority=good_auth, reason="retire")
    assert arch["changed"] is True and arch["state"] == "archived"

    dup = refs.apply_lifecycle("talomnia.doc", action="archive", event_seq=1, authority=good_auth, reason="retire")
    assert dup["changed"] is False and dup["duplicate"] is True

    with pytest.raises(CustodiumError) as ei_stale:
        refs.apply_lifecycle("talomnia.doc", action="restore", event_seq=1, authority=good_auth, reason="conflict")
    assert ei_stale.value.code == STALE_CONTRACT

    rest = refs.apply_lifecycle("talomnia.doc", action="restore", event_seq=2, authority=good_auth, reason="reopen")
    assert rest["changed"] is True and rest["state"] == "active"


def test_projector_readback_mismatch_fails_closed_without_advancing_cursor(tmp_path: Path):
    cat = Catalog(tmp_path / "rb.db")
    open_obj = {"type": "object"}
    cat.register_project(
        {
            "namespace": "ns-rb",
            "project_id": "proj-rb",
            "title": "Readback Project",
            "purpose": "Verify projector readback check",
            "operations": [
                {
                    "operation_id": "op.read",
                    "version": "1",
                    "doc": {"title": "Read", "purpose": "Read"},
                    "exec": {
                        "risk_class": "read",
                        "idempotency": "read_only",
                        "input_schema": open_obj,
                        "output_schema": open_obj,
                        "adapter": {"kind": "stub", "config": {}},
                    },
                }
            ],
        }
    )

    class LaggingReadbackIndex(InMemorySearchIndexClient):
        def readback_generation(self, namespace: str):
            st = super().readback_generation(namespace)
            if st is None:
                return None
            # Return a mismatched generation to trigger fail-closed readback failure
            return type(st)(
                namespace=st.namespace,
                generation="kb-gen-stale-wrong",
                catalog_seq=st.catalog_seq,
                ref_seq=st.ref_seq,
                snapshot_digest=st.snapshot_digest,
                doc_count=st.doc_count,
                updated_at=st.updated_at,
            )

    idx = LaggingReadbackIndex()
    proj = KBProjector(cat, idx, namespace="ns-rb")
    with pytest.raises(SearchIndexUnavailableError, match="readback verification failed"):
        proj.sync(full=True)
    # Cursor must not have advanced on failed readback
    assert proj._last_catalog_seq == 0
    assert proj._synced_once is False


def test_http_scrutator_index_client_url_redirect_secret_and_loopback_roundtrip(tmp_path: Path):
    # Non-HTTPS remote and credential-bearing URLs refused at construction
    for bad_url in (
        "http://scrutator.internal:8080",
        "https://user:pass@scrutator.example.test",
        "https://scrutator.example.test?token=1",
        "ftp://scrutator.example.test",
    ):
        with pytest.raises(CustodiumError) as ei:
            HttpScrutatorIndexClient(
                bad_url,
                secrets=MemorySecrets({"k": "v"}),
                api_key_secret_ref="k",
            )
        assert ei.value.code == INVALID_REQUEST

    tok = "synthetic-http-scrutator-key"
    cat = Catalog(tmp_path / "http.db")
    open_obj = {"type": "object"}
    cat.register_project(
        {
            "namespace": "ns-http",
            "project_id": "proj-http",
            "title": "HTTP Projected",
            "purpose": "Test HTTP Scrutator adapter",
            "operations": [
                {
                    "operation_id": "items.get",
                    "version": "1",
                    "doc": {"title": "Items Get", "purpose": "Get items"},
                    "exec": {
                        "risk_class": "read",
                        "idempotency": "read_only",
                        "input_schema": open_obj,
                        "output_schema": open_obj,
                        "adapter": {"kind": "stub", "config": {}},
                    },
                }
            ],
        }
    )

    with _LoopbackScrutatorServer(tok) as srv:
        client = HttpScrutatorIndexClient(
            srv.base_url,
            secrets=MemorySecrets({"scrutator_ref": tok}),
            api_key_secret_ref="scrutator_ref",
        )
        projector = KBProjector(cat, client, namespace="ns-http")
        rcpt = projector.sync(full=True)
        assert rcpt.readback_verified is True
        assert rcpt.docs_upserted == 2

        search_res = client.search("ns-http", "items", kind="operation", limit=5)
        assert search_res.generation == rcpt.generation
        assert [d["id"] for d in search_res.items] == ["operation:proj-http:items.get"]
        assert search_res.items[0]["admitted_for_execution"] is False

        # Tombstone triggers delete_batch over HTTP
        cat.tombstone_project("proj-http")
        rcpt2 = projector.sync()
        assert rcpt2.readback_verified is True
        assert rcpt2.docs_deleted == 2
        assert client.get_document("ns-http", "operation:proj-http:items.get") is None

        # Redirect refused
        with pytest.raises(SearchIndexUnavailableError, match="redirect refused"):
            client.readback_generation("redirect-test")

        # Missing secret refused before any HTTP call
        before_reqs = len(srv.requests_seen)
        unmapped = HttpScrutatorIndexClient(
            srv.base_url,
            secrets=MemorySecrets({}),
            api_key_secret_ref="missing_ref",
        )
        with pytest.raises(CustodiumError) as ei_sec:
            unmapped.search("ns-http", "items")
        assert ei_sec.value.code == UNAVAILABLE
        assert len(srv.requests_seen) == before_reqs

        # Confirm zero mock-only /v1/projections/ routes were ever used
        assert srv.requests_seen
        assert all(not path.startswith("/v1/projections/") for _, path in srv.requests_seen)


def test_scrutator_v03_wire_protocol_v1_v2_readback_stale_revocation_and_fail_closed(tmp_path: Path):
    """Verify ScrutatorV03Client against a faithful Scrutator v0.3.0 loopback server.

    Covers:
    - Real v0.3.0 routes only: POST /v1/index (X-KB-Feeder-Token), DELETE /v1/index
      (X-KB-Rollback-Token), POST /v1/search, POST /v1/fetch, GET /v1/chunks (Bearer).
    - v1 -> v2 content_hash + index_snapshot_id readback advancement with stable source_id.
    - Stale-index revocation blocking via live KBAuthorityGuard + unaffected peer control.
    - Fail-closed guards: non-HTTPS mesh URL, 3xx redirect refusal, content_hash tamper,
      admitted_for_execution=True refusal, and missing-secret 0-HTTP-hit UNAVAILABLE.
    """
    # Plain mesh HTTP refused fail-closed at construction
    for bad_url in ("http://100.90.7.20:8310", "http://scrutator.internal:8310"):
        with pytest.raises(CustodiumError) as ei_url:
            ScrutatorV03Client(
                bad_url,
                secrets=MemorySecrets({"b": "v"}),
                bearer_secret_ref="b",
            )
        assert ei_url.value.code == INVALID_REQUEST

    ns = "custodium-arcana"
    bearer_tok = "synthetic-v03-reader-token"
    feeder_tok = "synthetic-v03-feeder-token"
    rollback_tok = "synthetic-v03-rollback-token"
    pub_auth = _pub_authority()
    open_obj = {"type": "object"}

    cat = Catalog(tmp_path / "v03.db")
    refs = KnowledgeReferenceStore()

    def _alpha_card(version: str, title: str, purpose: str) -> dict:
        return {
            "namespace": ns,
            "project_id": "proj-alpha",
            "title": "Alpha Service",
            "purpose": "Versioned alpha project for Scrutator v0.3.0 readback test",
            "owner": "team-alpha",
            "visibility": "workspace",
            "operations": [
                {
                    "operation_id": "alpha.items.list",
                    "version": version,
                    "doc": {"title": title, "purpose": purpose, "tags": ["alpha", "catalog"]},
                    "exec": {
                        "risk_class": "read",
                        "idempotency": "read_only",
                        "input_schema": open_obj,
                        "output_schema": open_obj,
                        "adapter": {"kind": "stub", "config": {}},
                    },
                }
            ],
        }

    cat.register_project(_alpha_card("1", "Alpha Items v1", "Initial v1 alpha listing"))
    cat.register_project(
        {
            "namespace": ns,
            "project_id": "proj-peer",
            "title": "Peer Service",
            "purpose": "Unaffected peer control project",
            "owner": "team-peer",
            "visibility": "workspace",
            "operations": [
                {
                    "operation_id": "peer.items.list",
                    "version": "1",
                    "doc": {"title": "Peer Items", "purpose": "Unaffected peer read op", "tags": ["peer"]},
                    "exec": {
                        "risk_class": "read",
                        "idempotency": "read_only",
                        "input_schema": open_obj,
                        "output_schema": open_obj,
                        "adapter": {"kind": "stub", "config": {}},
                    },
                }
            ],
        }
    )
    refs.publish(
        reference_id="talomnia.alpha-guide",
        namespace=ns,
        project_id="proj-alpha",
        revision="1",
        title="Talomnia Alpha Guide v1",
        purpose="Initial Talomnia knowledge reference",
        owner="team-alpha",
        visibility="workspace",
        source_system="talomnia",
        source_uri="talomnia://spaces/arcanada/alpha-guide/v1",
        content_digest=digest_bytes(b"talomnia-alpha-v1"),
        authority=pub_auth,
        tags=["talomnia", "alpha"],
        depends_on_project_id="proj-alpha",
    )

    secrets = MemorySecrets(
        {
            "scrutator_bearer": bearer_tok,
            "scrutator_feeder": feeder_tok,
            "scrutator_rollback": rollback_tok,
        }
    )

    with _LoopbackScrutatorServer(
        bearer_tok,
        feeder_token=feeder_tok,
        rollback_token=rollback_tok,
        content_exact=True,
    ) as srv:
        # Unauthenticated /health matches live Scrutator v0.3.0
        health = httpx.get(f"{srv.base_url}/health", timeout=5.0)
        assert health.status_code == 200
        assert health.json() == {"status": "ok", "service": "Scrutator", "version": "0.3.0"}

        with ScrutatorV03Client(
            srv.base_url,
            secrets=secrets,
            bearer_secret_ref="scrutator_bearer",
            feeder_secret_ref="scrutator_feeder",
            rollback_secret_ref="scrutator_rollback",
            write_mode="feeder",
        ) as client:
            projector = KBProjector(cat, client, namespace=ns, references=refs)
            rcpt_v1 = projector.sync(full=True)
            assert rcpt_v1.readback_verified is True
            assert rcpt_v1.docs_upserted == 5

            # Search + fetch + chunks readback at v1
            op_doc_id = "operation:proj-alpha:alpha.items.list"
            ref_doc_id = "reference:talomnia.alpha-guide"
            op_source_path = projection_doc_source_path(ns, op_doc_id)
            ref_source_path = projection_doc_source_path(ns, ref_doc_id)
            expected_op_source_id = compute_scrutator_doc_id(ns, op_source_path)
            expected_ref_source_id = compute_scrutator_doc_id(ns, ref_source_path)

            raw_search_v1 = client.search_raw(query="alpha", namespace=ns, limit=10)
            hits_by_path_v1 = {h.source_path: h for h in raw_search_v1.results}
            assert op_source_path in hits_by_path_v1
            assert ref_source_path in hits_by_path_v1

            op_hit_v1 = hits_by_path_v1[op_source_path]
            assert op_hit_v1.source_id == expected_op_source_id
            assert op_hit_v1.content_hash.startswith("sha256:")
            assert op_hit_v1.citation is not None
            assert op_hit_v1.citation["score_kind"] == "rrf"
            assert op_hit_v1.citation["relevance_score"] > 0.0
            assert op_hit_v1.admitted_for_execution is False

            op_fetch_v1 = client.fetch_document(by="source_id", doc_id=expected_op_source_id, range_spec="full")
            ref_fetch_v1 = client.fetch_document(by="source_id", doc_id=expected_ref_source_id, range_spec="full")
            assert op_fetch_v1 is not None and ref_fetch_v1 is not None
            assert op_fetch_v1.source_id == expected_op_source_id
            assert op_fetch_v1.path == op_source_path
            assert op_fetch_v1.namespace == ns
            assert op_fetch_v1.content_exact is True
            assert op_fetch_v1.content_hash == op_hit_v1.content_hash
            assert op_fetch_v1.content_hash == compute_scrutator_content_hash(op_fetch_v1.content)
            assert op_fetch_v1.index_snapshot_id == compute_scrutator_index_snapshot_id(
                op_fetch_v1.source_id, op_fetch_v1.indexed_at
            )
            assert op_fetch_v1.admitted_for_execution is False
            assert ref_fetch_v1.admitted_for_execution is False

            chunks_v1 = client.get_chunks(source_path=op_source_path, namespace=ns)
            assert len(chunks_v1) == 1
            assert chunks_v1[0]["source_path"] == op_source_path
            assert chunks_v1[0]["metadata"]["section"]["doc_id"] == expected_op_source_id
            assert chunks_v1[0]["metadata"]["section"]["doc_content_hash"] == op_fetch_v1.content_hash
            assert chunks_v1[0]["admitted_for_execution"] is False

            # Advance source to v2 -> prove content_hash and index_snapshot_id advance while source_id stays stable
            cat.register_project(_alpha_card("2", "Alpha Items v2", "Updated v2 alpha listing"))
            refs.publish(
                reference_id="talomnia.alpha-guide",
                namespace=ns,
                project_id="proj-alpha",
                revision="2",
                title="Talomnia Alpha Guide v2",
                purpose="Updated v2 Talomnia knowledge reference",
                owner="team-alpha",
                visibility="workspace",
                source_system="talomnia",
                source_uri="talomnia://spaces/arcanada/alpha-guide/v2",
                content_digest=digest_bytes(b"talomnia-alpha-v2"),
                authority=pub_auth,
                tags=["talomnia", "alpha", "v2"],
                depends_on_project_id="proj-alpha",
            )
            rcpt_v2 = projector.sync()
            assert rcpt_v2.readback_verified is True
            assert rcpt_v2.generation != rcpt_v1.generation

            op_fetch_v2 = client.fetch_document(by="source_id", doc_id=expected_op_source_id, range_spec="full")
            ref_fetch_v2 = client.fetch_document(by="source_id", doc_id=expected_ref_source_id, range_spec="full")
            assert op_fetch_v2 is not None and ref_fetch_v2 is not None
            assert op_fetch_v2.source_id == op_fetch_v1.source_id
            assert op_fetch_v2.content_hash != op_fetch_v1.content_hash
            assert op_fetch_v2.index_snapshot_id != op_fetch_v1.index_snapshot_id
            assert op_fetch_v2.indexed_at != op_fetch_v1.indexed_at
            assert op_fetch_v2.content_exact is True
            assert op_fetch_v2.admitted_for_execution is False
            assert ref_fetch_v2.source_id == ref_fetch_v1.source_id
            assert ref_fetch_v2.content_hash != ref_fetch_v1.content_hash
            assert ref_fetch_v2.index_snapshot_id != ref_fetch_v1.index_snapshot_id
            assert ref_fetch_v2.admitted_for_execution is False

            # Capture pre-revocation docs for stale-index poisoning test
            stale_op_doc = client.get_document(ns, op_doc_id)
            stale_ref_doc = client.get_document(ns, ref_doc_id)
            assert stale_op_doc is not None and stale_ref_doc is not None
            assert stale_op_doc["revision"] == "2" and stale_ref_doc["revision"] == "2"

            # Revoke proj-alpha and talomnia.alpha-guide -> DELETE /v1/index removes them
            cat.tombstone_project("proj-alpha")
            refs.apply_lifecycle(
                "talomnia.alpha-guide",
                action="revoke",
                event_seq=1,
                authority=pub_auth,
                reason="revoked for v0.3.0 stale-index blocking test",
            )
            rcpt_v3 = projector.sync()
            assert rcpt_v3.readback_verified is True
            assert rcpt_v3.docs_deleted == 3
            assert client.fetch_document(by="source_id", doc_id=expected_op_source_id) is None
            assert client.get_document(ns, ref_doc_id) is None

            # Poison Scrutator index with stale active-looking revoked docs at current generation
            for stale_doc in (stale_op_doc, stale_ref_doc):
                poisoned = dict(stale_doc)
                poisoned["catalog_generation"] = rcpt_v3.generation
                poisoned["revoked"] = False
                poisoned["archived"] = False
                poisoned["incompatible"] = False
                poisoned["state"] = "active"
                srv.inject_stale_projection_document(ns, poisoned)

            policy = FilePolicy(
                actors={
                    f"{ns}/reader": {
                        "projects": {"proj-alpha": ["read"], "proj-peer": ["read"]},
                        "programs": [],
                    }
                }
            )
            adapter = KBProjectionSearchAdapter(
                catalog=cat,
                policy=policy,
                index=client,
                projector=projector,
                references=refs,
            )
            actor = Actor(actor_id="reader", namespace=ns)
            ctx = CallContext(
                actor=actor,
                invocation_id="inv-v03-1",
                call_key="call-v03-1",
                secrets=MemorySecrets({}),
            )
            op_stub = {"exec": {"adapter": {"config": {"fallback_mode": "stale_unavailable"}}}}

            blocked_before = adapter.telemetry["blocked_stale_hits"]
            alpha_res = adapter.invoke(op_stub, {"namespace": ns, "query": "alpha", "limit": 10}, ctx)
            assert alpha_res["items"] == []
            assert adapter.telemetry["blocked_stale_hits"] - blocked_before >= 2

            for stale_hit in (stale_op_doc, stale_ref_doc):
                with pytest.raises(CustodiumError) as ei_sel:
                    adapter.guard.assert_selectable(actor, stale_hit)
                assert ei_sel.value.code == NOT_FOUND

            # Unaffected peer remains retrievable over real Scrutator v0.3.0 HTTP
            peer_res = adapter.invoke(op_stub, {"namespace": ns, "query": "peer", "kind": "operation", "limit": 10}, ctx)
            assert [i["id"] for i in peer_res["items"]] == ["operation:proj-peer:peer.items.list"]
            assert peer_res["items"][0]["admitted_for_execution"] is False

            # Tampered content_hash on content_exact=True refused fail-closed
            peer_doc_path = projection_doc_source_path(ns, "operation:proj-peer:peer.items.list")
            peer_source_id = compute_scrutator_doc_id(ns, peer_doc_path)
            srv.set_tampered_content_hash(peer_source_id, True)
            with pytest.raises(SearchIndexUnavailableError, match="content_hash mismatch"):
                client.fetch_document(by="source_id", doc_id=peer_source_id, range_spec="full")
            srv.set_tampered_content_hash(peer_source_id, False)

            # Server attempting admitted_for_execution=True refused fail-closed on search & fetch
            srv.set_injected_admitted_flag(peer_source_id, True)
            with pytest.raises(SearchIndexUnavailableError, match="execution admission"):
                client.fetch_document(by="source_id", doc_id=peer_source_id, range_spec="full")
            with pytest.raises(SearchIndexUnavailableError, match="execution admission"):
                client.search_raw(query="peer", namespace=ns, limit=5)
            srv.set_injected_admitted_flag(peer_source_id, False)

            # 3xx redirects refused fail-closed on both POST /v1/fetch and POST /v1/search
            with pytest.raises(SearchIndexUnavailableError, match="redirect refused"):
                client.readback_generation("redirect-test")
            with pytest.raises(SearchIndexUnavailableError, match="redirect refused"):
                client.search_raw(query="peer", namespace="redirect-test", limit=5)

        # Missing secret refused with UNAVAILABLE and ZERO HTTP requests across all 3 credential types
        reqs_before = len(srv.requests_seen)
        no_bearer = ScrutatorV03Client(
            srv.base_url,
            secrets=MemorySecrets({}),
            bearer_secret_ref="missing_bearer",
            feeder_secret_ref="missing_feeder",
            rollback_secret_ref="missing_rollback",
            write_mode="feeder",
        )
        with pytest.raises(CustodiumError) as ei_b:
            no_bearer.search_raw(query="peer", namespace=ns)
        assert ei_b.value.code == UNAVAILABLE
        with pytest.raises(CustodiumError) as ei_f:
            no_bearer.index_document(content="# Doc\nbody", source_path="docs/x.md", namespace=ns)
        assert ei_f.value.code == UNAVAILABLE
        with pytest.raises(CustodiumError) as ei_r:
            no_bearer.delete_source(namespace=ns, source_path="docs/x.md")
        assert ei_r.value.code == UNAVAILABLE
        assert len(srv.requests_seen) == reqs_before

        # Verify ONLY real Scrutator v0.3.0 routes and strict auth header separation were used
        allowed_routes = {
            ("GET", "/health"),
            ("POST", "/v1/index"),
            ("DELETE", "/v1/index"),
            ("POST", "/v1/search"),
            ("POST", "/v1/fetch"),
            ("GET", "/v1/chunks"),
        }
        seen_routes = {(m, p.split("?", 1)[0]) for m, p in srv.requests_seen}
        assert seen_routes == allowed_routes

        for method, path, hdrs in srv.headers_seen:
            clean_path = path.split("?", 1)[0]
            if method == "POST" and clean_path == "/v1/index":
                assert hdrs.get("x-kb-feeder-token") == feeder_tok
                assert "authorization" not in hdrs
                assert "x-kb-rollback-token" not in hdrs
            elif method == "DELETE" and clean_path == "/v1/index":
                assert hdrs.get("x-kb-rollback-token") == rollback_tok
                assert "authorization" not in hdrs
                assert "x-kb-feeder-token" not in hdrs
            elif clean_path in ("/v1/search", "/v1/fetch", "/v1/chunks"):
                assert hdrs.get("authorization") == f"Bearer {bearer_tok}"
                assert "x-kb-feeder-token" not in hdrs
                assert "x-kb-rollback-token" not in hdrs


def test_kb01_served_mcp_principal_revocation_blocks_lookup_immediately(tmp_path: Path):
    """AuthArcanaAuthPort principal revocation immediately returns HTTP 401 on /mcp."""
    ns = "kb-rev"
    cat = Catalog(tmp_path / "rev.db")
    open_obj = {"type": "object"}
    cat.register_interface(
        {
            "interface_id": KB_SEARCH_INTERFACE_ID,
            "risk_class": "read",
            "idempotency": "read_only",
            "input_schema": open_obj,
            "output_schema": open_obj,
        }
    )
    cat.register_project(
        {
            "namespace": ns,
            "project_id": "kb-search",
            "title": "KB Search",
            "purpose": "Search",
            "operations": [
                {
                    "operation_id": "search",
                    "version": "1",
                    "doc": {"title": "Search", "purpose": "Search"},
                    "exec": {
                        "implements": KB_SEARCH_INTERFACE_ID,
                        "risk_class": "read",
                        "idempotency": "read_only",
                        "input_schema": open_obj,
                        "output_schema": open_obj,
                        "adapter": {"kind": "kb_projection", "config": {}},
                    },
                }
            ],
        }
    )
    kb_manifest, kb_source, _ = load_kb_projection_lookup_r2()
    cat.register_program(kb_manifest, kb_source)

    idx = InMemorySearchIndexClient()
    proj = KBProjector(cat, idx, namespace=ns)
    proj.sync(full=True)

    auth = AuthArcanaAuthPort(default_namespace=ns)
    tok = "synthetic-rev-consumer-tok"
    auth.register_binding(tok, actor_id="alice", namespace=ns)
    policy = auth.wrap_policy(
        FilePolicy(
            actors={
                f"{ns}/alice": {
                    "projects": {"kb-search": ["read"]},
                    "programs": ["kb.projection.lookup"],
                }
            }
        )
    )
    adapter = KBProjectionSearchAdapter(catalog=cat, policy=policy, index=idx, projector=proj)
    gw = Gateway(cat, policy, MemorySecrets({}), {"kb_projection": adapter})

    with _ServedMcpFixture(gw, auth) as srv:
        is_err, res = srv.call_tool(
            tok,
            "custodium.execute",
            {
                "program_id": "kb.projection.lookup",
                "arguments": {"project_id": "kb-search", "namespace": ns, "query": "kb-search"},
            },
        )
        assert not is_err and res["result"]["status"] == "ok"

        auth.revoke(f"{ns}/alice")
        r = httpx.post(
            f"{srv.base_url}/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            headers={"Authorization": f"Bearer {tok}"},
            timeout=5.0,
        )
        assert r.status_code == 401


def test_kb01_full_qualification_all_four_c137_criteria_over_served_mcp():
    """Verify KB-01-1, KB-01-2, KB-01-3, and KB-01-4 end-to-end over served 3-tool MCP."""
    report = run_kb01_qualification()
    assert report["schema"] == KB_QUAL_RECEIPT_SCHEMA
    assert report["capability"] == "KB-01"
    assert report["work_item_id"] == KB_WORK_ITEM_ID
    assert report["profile"] == PROFILE
    assert report["overall_verdict"] == "PASS"
    assert report["passed_count"] == 4
    assert report["total_criteria"] == 4
    assert report["report_digest"].startswith("sha256:")

    # Served 3-tool MCP surface
    mcp_info = report["served_mcp"]
    assert mcp_info["health_status"] == "ok"
    assert mcp_info["unauthenticated_status"] == 401
    assert mcp_info["forged_bearer_status"] == 401
    assert mcp_info["tools"] == sorted(TOOL_NAMES)

    # KB-01-1: Authorized projection of project, operation, program, reference with owner/provenance/visibility
    c1 = report["criteria"]["kb01_1"]
    assert c1["verdict"] == "PASS"
    assert c1["unauthorized_reference_publish_code"] == AUTHZ_DENIED
    assert c1["projected_kinds"] == ["operation", "program", "project", "reference"]
    assert c1["readback_verified"] is True
    assert c1["all_admitted_for_execution_false"] is True
    assert c1["outsider_cross_namespace_code"] == NOT_FOUND

    # KB-01-2: Source change -> generation increment + exact readback + 3-tool retrieval
    c2 = report["criteria"]["kb01_2"]
    assert c2["verdict"] == "PASS"
    assert c2["generation_after"] != c2["generation_before"]
    assert c2["catalog_seq_after"] > c2["catalog_seq_before"]
    assert c2["ref_seq_after"] > c2["ref_seq_before"]
    assert c2["readback_verified"] is True
    t3 = c2["three_tools_verified"]
    assert t3["search_candidate"] == "kb.projection.lookup"
    assert t3["describe_operation_revision"] == "2"
    assert t3["execute_lookup_generation"] == c2["generation_after"]
    assert t3["execute_operation_record"]["revision"] == "2"
    assert t3["execute_operation_record"]["admitted_for_execution"] is False
    assert t3["execute_reference_record"]["revision"] == "2"
    assert t3["execute_reference_record"]["admitted_for_execution"] is False

    # KB-01-3: Revoked/archived/incompatible blocked on stale index + dependency refresh + peer control
    c3 = report["criteria"]["kb01_3"]
    assert c3["verdict"] == "PASS"
    assert c3["dependency_refreshes"] >= 2
    assert c3["blocked_stale_hits_delta"] >= 4
    assert c3["stale_selection_denial_codes"] == {
        "revoked_op": NOT_FOUND,
        "archived_program": NOT_FOUND,
        "incompatible_program": INCOMPATIBLE_OPERATION,
        "incompatible_reference": INCOMPATIBLE_OPERATION,
    }
    assert c3["mcp_denials"] == {
        "revoked_op_describe": NOT_FOUND,
        "archived_program_execute": NOT_FOUND,
        "incompatible_program_execute": INCOMPATIBLE_OPERATION,
    }
    peer = c3["unaffected_peer_control"]
    assert "operation:proj-peer:peer.items.list" in peer["retrieved_ids"]
    assert "program:prog.peer.reader@1" in peer["retrieved_ids"]
    assert "reference:talomnia.peer-handbook" in peer["retrieved_ids"]
    assert peer["peer_program_execute_state"] == "succeeded"

    # KB-01-4: Index outage & missed event -> stale_unavailable + bounded authoritative fallback;
    #          search hit NEVER grants execution rights
    c4 = report["criteria"]["kb01_4"]
    assert c4["verdict"] == "PASS"
    assert c4["outage_strict_status"] == "stale_unavailable"
    assert c4["outage_fallback_status"] == "ok"
    assert c4["outage_fallback_record_count"] >= 1
    assert c4["missed_event_strict_status"] == "stale_unavailable"
    assert c4["missed_event_fallback_status"] == "ok"
    assert c4["missed_event_fallback_revision"] == "2"
    assert c4["search_hit_admitted_for_execution"] is False
    assert c4["unadmitted_hit_execute_code"] == AUTHZ_DENIED
    assert c4["unadmitted_hit_write_adapter_calls"] == 0
    assert c4["http_scrutator_client"]["loopback_sync_readback_verified"] is True
    assert c4["http_scrutator_client"]["redirect_refused"] is True
    assert c4["http_scrutator_client"]["missing_secret_error_code"] == UNAVAILABLE

    # Honest boundaries
    hb = report["honest_boundaries"]
    assert hb["live_arcana_prd_scrutator_ingestion"] == NOT_MEASURED
    assert hb["live_talomnia_upstream_connector"] == NOT_MEASURED
    assert hb["secrets_present"] is False


def test_kb01_cli_emits_receipt_file_0644_pure_ascii_no_secrets(tmp_path: Path):
    out_file = tmp_path / "kb01-receipt.json"
    proc = subprocess.run(
        [sys.executable, "-m", "custodium.kb_projector", "--out", str(out_file)],
        check=True,
        capture_output=True,
        text=True,
    )
    assert out_file.is_file()
    mode = stat.S_IMODE(os.stat(out_file).st_mode)
    assert mode == 0o644
    raw = out_file.read_bytes()
    assert raw.isascii()
    receipt = json.loads(raw.decode("ascii"))
    assert receipt == json.loads(proc.stdout)
    assert receipt["schema"] == KB_QUAL_RECEIPT_SCHEMA
    assert receipt["overall_verdict"] == "PASS"
    assert receipt["passed_count"] == 4
    assert receipt["honest_boundaries"]["live_arcana_prd_scrutator_ingestion"] == NOT_MEASURED
    assert "kb01-synthetic-" not in raw.decode("ascii")
