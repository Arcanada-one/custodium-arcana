"""PORT-01 qualification test suite (PORT-01-1 through PORT-01-4).

Verifies portable contributor bootstrap in a separate namespace with zero private Arcanada
infrastructure/credentials, equivalent configured identity/search/knowledge/model/provider ports
with real adapter invocation and denial evidence, immutable program reuse across distinct
project/provider bindings and fresh inputs, and unavailable/incompatible/revoked provider
controls with explicitly admitted equivalent-route selection and zero unauthorized fallback.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from custodium import PROFILE, TOOL_NAMES, eval_port01


def test_port01_1_independent_contributor_bootstrap_three_tools_and_namespace_isolation():
    res = eval_port01.qualify_port01_1_bootstrap(
        namespace="contrib-acme",
        fresh_wheel=False,
    )
    assert res["criterion"] == "PORT-01-1"
    assert res["verdict"] == "PASS"
    assert res["namespace"] == "contrib-acme"
    assert res["stripped_env_forbidden_count"] == 0
    assert res["private_arcanada_infra_used"] is False
    assert res["private_arcanada_credentials_used"] == 0
    assert res["health"]["status"] == "ok"
    assert res["health"]["profile"] == PROFILE
    assert res["health"]["tools"] == list(TOOL_NAMES)
    assert res["mcp_tools_list"] == list(TOOL_NAMES)
    assert len(res["mcp_tools_list"]) == 3
    assert res["unauthenticated_http_status"] == 401
    assert res["forged_bearer_http_status"] == 401
    assert res["provider_a_http_hits"] >= 1
    assert res["bootstrap_execute_titles"] == ["Alpha Ticket 1", "Alpha Ticket 2"]
    assert res["cross_namespace_search_status"] == "no_match"


def test_port01_2_equivalent_identity_search_knowledge_model_and_provider_ports():
    res = eval_port01.qualify_port01_2_equivalent_ports(namespace="contrib-acme")
    assert res["criterion"] == "PORT-01-2"
    assert res["verdict"] == "PASS"
    assert res["qualified_ports"] == ["identity", "knowledge", "model", "provider", "search"]

    for port_name in ("identity", "search", "knowledge", "model", "provider"):
        ev = res["ports"][port_name]
        assert ev["positive_http_hit_delta"] >= 1
        assert ev["policy_denial_code"] == "AUTHZ_DENIED"
        assert ev["unbound_caller_denial_code"] == "AUTHZ_DENIED"
        assert ev["cross_namespace_denial_code"] == "NOT_FOUND"
        assert ev["unauthorized_http_hits"] == 0

    assert res["ports"]["identity"]["wrong_identity_introspection_http_status"] == 401
    assert res["ports"]["identity"]["revoked_principal_http_status"] == 401
    assert res["ports"]["search"]["gateway_search_denied_status"] == "denied"
    assert res["ports"]["search"]["search_hit_confers_execution_rights"] is False
    assert res["ports"]["search"]["unadmitted_candidate_execute_code"] == "AUTHZ_DENIED"
    assert res["ports"]["knowledge"]["positive_result_summary"]["admitted_for_execution"] is False
    assert res["ports"]["model"]["abstention_decision"] == "abstain"
    assert res["ports"]["model"]["malformed_output_error_code"] == "UPSTREAM_ERROR"
    assert res["ports"]["provider"]["write_denial_code"] == "AUTHZ_DENIED"
    assert res["observations_recorded"] > 0


def test_port01_3_immutable_program_reused_across_bindings_fresh_inputs_and_isolation():
    res = eval_port01.qualify_port01_3_immutable_reuse(namespace="contrib-acme")
    assert res["criterion"] == "PORT-01-3"
    assert res["verdict"] == "PASS"
    assert res["source_unchanged_after_reuse"] is True
    assert res["immutable_contract_digest"].startswith("sha256:")
    assert res["immutable_code_digest"].startswith("sha256:")
    assert len(res["reused_bindings"]) == 5

    by_binding = {b["binding"]: b for b in res["reused_bindings"]}
    assert by_binding["contrib-provider-a (initial)"]["titles"] == ["Alpha Ticket 1", "Alpha Ticket 2"]
    assert by_binding["contrib-provider-a (fresh-mutated)"]["titles"] == [
        "Alpha Ticket 1",
        "Alpha Ticket 2",
        "Alpha Fresh Live Item 4",
    ]
    assert by_binding["contrib-provider-b (equivalent-http)"]["titles"] == [
        "Beta Equivalent Closed 1",
        "Beta Equivalent Closed 2",
    ]
    assert by_binding["contrib-provider-fixture (fixture-adapter)"]["titles"] == [
        "Fixture Contributor Task 1",
        "Fixture Contributor Task 2",
    ]
    assert by_binding["contrib-provider-a (bob-scoped-isolation)"]["titles"] == ["Bob Scoped Alpha Item"]
    assert len({b["invocation_id"] for b in res["reused_bindings"]}) == 5
    assert res["cross_principal_status_code"] == "NOT_FOUND"
    assert res["cross_namespace_status_code"] == "NOT_FOUND"


def test_port01_4_unavailable_incompatible_revoked_controls_and_admitted_equivalent_route():
    res = eval_port01.qualify_port01_4_provider_controls(namespace="contrib-acme")
    assert res["criterion"] == "PORT-01-4"
    assert res["verdict"] == "PASS"

    c = res["controls"]
    assert c["unavailable_http_503"]["error_code"] == "UPSTREAM_ERROR"
    assert c["unavailable_http_503"]["preserved_ledger_state"] == "failed"
    assert c["unavailable_http_503"]["silent_fallback_hits"] == 0
    assert c["unavailable_missing_secret"]["error_code"] == "UNAVAILABLE"
    assert c["unavailable_missing_secret"]["upstream_hits_delta"] == 0
    assert c["unavailable_missing_adapter"]["error_code"] == "UNAVAILABLE"

    assert c["incompatible_signature"]["excluded_from_search"] is True
    assert c["incompatible_signature"]["error_code"] == "INCOMPATIBLE_OPERATION"
    assert c["incompatible_signature"]["upstream_hits_delta"] == 0
    assert c["incompatible_redirect_refused"]["error_code"] == "UPSTREAM_ERROR"
    assert c["incompatible_redirect_refused"]["redirect_target_hits"] == 0
    assert c["stale_contract_refused"]["error_code"] == "STALE_CONTRACT"

    assert c["revoked_caller_binding"]["dispatch_error_code"] == "AUTHZ_DENIED"
    assert c["revoked_caller_binding"]["prior_status_error_code"] == "AUTHZ_DENIED"
    assert c["revoked_caller_binding"]["original_ledger_preserved"] is True
    assert c["revoked_caller_binding"]["unaffected_peer_still_succeeded"] is True
    assert c["revoked_principal"]["mcp_http_status"] == 401
    assert c["tombstoned_provider"]["dispatch_error_code"] == "INCOMPATIBLE_OPERATION"
    assert c["tombstoned_provider"]["prior_status_error_code"] == "AUTHZ_DENIED"
    assert c["tombstoned_provider"]["original_ledger_preserved"] is True

    assert c["admitted_equivalent_route"]["evidence_project_id"] == "contrib-provider-b"
    assert c["admitted_equivalent_route"]["titles"] == ["Beta Equivalent Open 1"]
    assert c["admitted_equivalent_route"]["original_failed_invocation_preserved"] is True
    assert c["unauthorized_fallback_refused"]["unadmitted_policy_error_code"] == "AUTHZ_DENIED"
    assert c["unauthorized_fallback_refused"]["unbound_caller_error_code"] == "AUTHZ_DENIED"
    assert c["unauthorized_fallback_refused"]["unauthorized_provider_http_hits"] == 0

    assert c["uncertain_write_rebind_refused"]["initial_error_code"] == "OUTCOME_UNKNOWN"
    assert c["uncertain_write_rebind_refused"]["rebind_resume_error_code"] == "OUTCOME_UNKNOWN"
    assert c["uncertain_write_rebind_refused"]["preserved_state"] == "outcome_unknown"


def test_port01_cli_outputs_valid_receipt_with_no_secret_leakage(tmp_path):
    out_file = tmp_path / "port01-receipt.json"
    proc = subprocess.run(
        [sys.executable, "-m", "custodium.eval_port01", "--out", str(out_file)],
        check=True,
        capture_output=True,
        text=True,
    )
    report = json.loads(proc.stdout)
    assert out_file.exists()
    assert json.loads(out_file.read_text()) == report
    assert report["schema"] == eval_port01.PORT01_SCHEMA
    assert report["overall_verdict"] == "PASS"
    assert report["passed_count"] == 4
    assert report["total_criteria"] == 4
    assert report["report_digest"].startswith("sha256:")
    eval_port01._assert_no_secret_leak(report, label="cli-test")
