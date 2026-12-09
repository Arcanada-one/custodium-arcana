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
    SearchIndexUnavailableError,
    _LoopbackScrutatorServer,
    _ServedMcpFixture,
    build_projection_document,
    load_kb_projection_lookup_r2,
    run_kb01_qualification,
)
from custodium.ports import FilePolicy, MemorySecrets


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
