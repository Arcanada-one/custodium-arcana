"""The governed core behind the three tools: search, describe and execute."""

from __future__ import annotations

import json
import sqlite3
import re
import uuid
from importlib import resources
from typing import Any

import jsonschema

from . import PROFILE, schemas
from .catalog import RISK_ORDER, Catalog, now, signature
from .catalog import ledger_holds_placeholder, ledger_scrub
from .adapters import DEFAULT_MAX_RESPONSE_BYTES, caller_binding, has_caller_binding, is_personal
from .digest import canonical, digest
from .errors import (
    ARGUMENTS_REQUIRED, AUTHZ_DENIED, BUDGET_EXCEEDED, IDEMPOTENCY_CONFLICT, INCOMPATIBLE_OPERATION, INVALID_ARGUMENTS,
    INVALID_REQUEST, INVOCATION_CLAIMED, NOT_FOUND, OUTCOME_UNKNOWN, PROGRAM_REQUIRED, STALE_CONTRACT, UNAVAILABLE, UPSTREAM_ERROR,
    CustodiumError, OutcomeUnknown,
)
from .ports import Actor, Adapter, CallContext, PolicyPort, SecretsPort
from .role_switch import RoleResolutionResult, RoleSwitchPEP, check_invocation_owner
from .role_switch_wiring import extract_role_claim, resolve_gateway_context, sanitize_execute_request
from .runtime import Limits, RunTrace, run_program

TOKEN_RE = re.compile(r"[a-z0-9]+")
MODES = ("run", "reuse", "status", "resume", "cancel")
STALE_RUNNING_S = 120
DESCRIBE_BATCH_MAX_IDS = 16
DESCRIBE_ID_MAX_CHARS = 300


def _age_s(stamp: str) -> float:
    from datetime import datetime, timezone

    return (datetime.now(timezone.utc) - datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)).total_seconds()


def _v1_schema(name: str) -> dict:
    return json.loads(resources.files("custodium.v1").joinpath(name).read_text())


DISCOVERY_V1 = jsonschema.Draft202012Validator(_v1_schema("discovery-result.schema.json"))
REQUEST_V1 = jsonschema.Draft202012Validator(_v1_schema("capability-request.schema.json"))


def _tokens(text: str) -> set[str]:
    return set(TOKEN_RE.findall(text.lower()))


def _required_capabilities(op: dict | None) -> tuple[str, ...]:
    if not isinstance(op, dict):
        return ()
    ex = op.get("exec")
    if not isinstance(ex, dict):
        return ()
    caps = ex.get("required_capabilities")
    if not caps:
        return ()
    if isinstance(caps, (str, bytes)):
        return (str(caps),)
    return tuple(caps)


def _admitted(schema: Any, what: str) -> Any:
    """A stored schema is checked against the current policy again before it is used (C69/C205): a row admitted
    by an older revision must not acquire file/network retrieval or another dialect at runtime."""
    return schemas.admit(schema, f"{what}: the stored schema is no longer admitted;", UNAVAILABLE)


_UNSET: Any = object()


def _schema_error_detail(err: Any) -> str:
    """Return a value-free, secret-safe explanation of a JSON Schema validation error."""
    v = err.validator
    if v == "required":
        msg = str(getattr(err, "message", ""))
        if "'" in msg:
            parts = msg.split("'")
            if len(parts) >= 2 and parts[1]:
                return f"missing required property '{parts[1]}'"
        return "missing required property"
    if v == "additionalProperties":
        if isinstance(err.instance, dict) and isinstance(err.schema, dict):
            allowed = set(err.schema.get("properties", ()))
            extra = sorted(str(k) for k in err.instance if k not in allowed)
            if extra:
                return f"unexpected properties: {', '.join(extra[:8])}"
        return "unexpected property"
    if v == "type":
        return f"expected type {err.validator_value}"
    if v == "const":
        return f"expected const {json.dumps(err.validator_value)}"
    if v == "enum":
        vals = err.validator_value if isinstance(err.validator_value, list) else [err.validator_value]
        return f"expected one of {json.dumps(vals[:12])}"
    if v in ("minLength", "maxLength", "minimum", "maximum", "pattern", "minItems", "maxItems"):
        return f"{v}: {err.validator_value}"
    return str(v)


def _format_schema_errors(errors: list[Any], limit: int = 16) -> list[dict[str, str]]:
    ordered = sorted(errors, key=lambda e: ("/".join(map(str, e.path)), str(e.validator), _schema_error_detail(e)))
    return [
        {"path": "/".join(map(str, e.path)), "rule": str(e.validator), "detail": _schema_error_detail(e)}
        for e in ordered[:limit]
    ]


def _digest_only(op: dict | None) -> bool:
    return op is not None and op["exec"].get("ledger_arguments") == "digest"


def _kept_error(inv: dict, error: dict) -> dict:
    """The error as the ledger keeps it. For an operation whose arguments are never stored it is the code, the
    upstream status and a fixed sentence: no text that an adapter or a target could have filled from the input."""
    if not inv.get("digest_only") and "arguments_digest" not in inv["request"]:
        return error
    out = {"code": error.get("code"), "message": "the error text of this operation is not kept"}
    status = (error.get("details") or {}).get("status")
    if type(status) is int:
        out["details"] = {"status": status}
    return out


def _validate_args(schema: dict, args: Any, what: str) -> None:
    v = schemas.admitted_validator(schema, f"{what}: the stored schema is no longer admitted;", UNAVAILABLE)
    errors = sorted(v.iter_errors(args), key=lambda e: list(e.path))
    if not errors:
        return
    missing = []
    for e in errors:
        if e.validator == "required":
            m = re.match(r"'([^']+)' is a required property", e.message)
            if m:
                missing.append(m.group(1))
    if missing and len(missing) == len(errors):
        raise CustodiumError(ARGUMENTS_REQUIRED, f"{what}: required arguments are missing", missing=sorted(missing))
    raise CustodiumError(INVALID_ARGUMENTS, f"{what}: arguments do not match the declared schema",
                         errors=_format_schema_errors(errors))


def _refuse_placeholder(args: Any, what: str) -> None:
    """A webhook input that is the ledger's placeholder is a stored answer handed back, not a value."""
    if ledger_holds_placeholder(args, in_text=False):
        raise CustodiumError(INVALID_ARGUMENTS, f"{what}: a webhook argument is the ledger's placeholder, not a value")


class _BatchRights:
    """The policy as one batch asks it. The first question of a batch is ``visible_projects``.

    A policy may check the caller's identity behind every question and answer a failed check like a missing right.
    """

    def __init__(self, base: PolicyPort) -> None:
        self._base, self._asked = base, []

    def _ask(self, name: str, *args: Any, **required: Any) -> Any:
        answer = getattr(self._base, name)(*args, **required)
        self._asked.append((name, args, required, answer))
        return answer

    def visible_projects(self, actor: Actor) -> set[str]:
        return self._ask("visible_projects", actor)

    def allows(self, *args: Any, **required: Any) -> bool:
        return self._ask("allows", *args, **required)

    def allows_program(self, actor: Actor, program_id: str) -> bool:
        return self._ask("allows_program", actor, program_id)

    def confirm(self) -> None:
        """Ask again for the visible projects, the last right granted and every right refused; one other answer fails."""
        first, *rest = self._asked
        granted = [q for q in rest if q[3]][-1:]
        for name, args, required, answer in (first, *granted, *(q for q in rest if not q[3])):
            if getattr(self._base, name)(*args, **required) != answer:
                raise CustodiumError(UNAVAILABLE, "the caller's rights could not be confirmed for the whole batch; repeat the call")


class Gateway:
    def __init__(
        self,
        catalog: Catalog,
        policy: PolicyPort,
        secrets: SecretsPort,
        adapters: dict[str, Adapter],
        *,
        role_switch_pep: RoleSwitchPEP | None = None,
    ) -> None:
        self.catalog = catalog
        self.policy = policy
        self.secrets = secrets
        self.adapters = adapters
        self.role_switch_pep = role_switch_pep

    # ================================================================ search
    def search(self, actor: Actor, query: str, kinds: list[str] | None = None,
               project_ids: list[str] | None = None, limit: int = 10,
               acting_role: str | None = None, role_key: str | None = None,
               chat_session_ref: str | None = None) -> dict:
        role_claim = extract_role_claim(acting_role=acting_role, role_key=role_key, chat_session_ref=chat_session_ref)
        actor, eff_policy, _res = resolve_gateway_context(
            self.role_switch_pep, self.policy, actor, role_claim, operation_id="custodium.search", risk_class="read"
        )
        if not isinstance(query, str) or not query.strip():
            raise CustodiumError(ARGUMENTS_REQUIRED, "query is required", missing=["query"])
        kinds = kinds or ["program", "operation"]
        limit = max(1, min(int(limit), 32))
        request_id = str(uuid.uuid4())
        visible = eff_policy.visible_projects(actor)
        if project_ids:
            visible &= set(project_ids)
        pool = []
        if "operation" in kinds:
            for op in self.catalog.operations(visible):
                doc = op["doc"]
                text = " ".join([op["operation_id"], doc.get("title", ""), doc.get("purpose", ""), doc.get("description", ""),
                                 " ".join(doc.get("tags", [])), " ".join(doc.get("use_cases", [])), op["exec"].get("implements", "")])
                pool.append({"id": f"{op['project_id']}:{op['operation_id']}", "kind": "operation", "revision": op["version"],
                             "contract_digest": op["contract_digest"], "project_id": op["project_id"], "title": doc["title"],
                             "purpose": doc["purpose"], "risk_class": op["exec"]["risk_class"],
                             "interface": op["exec"].get("implements"), "direct_call": bool(op["exec"].get("direct_call")),
                             # current permission for this effect and, for a personal operation, the caller's own
                             # binding, decided before any missing-program classification
                             "allowed_for_caller": self._may_use(actor, op["project_id"], op, policy=eff_policy),
                             "_text": text})
        if "program" in kinds:
            for p in self.catalog.programs():
                if not eff_policy.allows_program(actor, p["program_id"]):
                    continue
                compatible = self._program_projects(actor, p, visible)
                if project_ids and not compatible:
                    continue
                # a ready program needs a concrete binding the caller may use now: every required operation of that
                # project permitted for its effect. Compatible but not permitted projects are not readiness; execute
                # still decides each actual call, so a conditional write path is not refused here.
                projects = [pid for pid in compatible if self._binding_permitted(actor, pid, p, policy=eff_policy)]
                m = p["manifest"]
                text = " ".join([p["program_id"], m.get("title", ""), m.get("purpose", ""), m.get("description", ""),
                                 " ".join(m.get("tags", [])), " ".join(m.get("use_cases", [])), " ".join(m["requires"])])
                pool.append({"id": p["program_id"], "kind": "program", "revision": p["revision"],
                             "contract_digest": p["contract_digest"], "title": m.get("title", ""), "purpose": m.get("purpose", ""),
                             "risk_class": m["max_risk_class"], "requires": m["requires"],
                             "projects": projects, "allowed_for_caller": bool(projects),
                             "_compatible": bool(compatible), "_text": text})
        exact = [c for c in pool if c["id"] == query.strip()]
        if exact:
            ranked, route = exact, "exact"
        else:
            q = _tokens(query)
            for c in pool:
                c["_score"] = len(q & _tokens(c["_text"]))
            # eligibility before relevance: the limit must not cut permitted reuse below a denied top hit (C56). An
            # exact id above is never reordered or substituted.
            ranked = sorted((c for c in pool if c["_score"] > 0),
                            key=lambda c: (not c["allowed_for_caller"], -c["_score"], c["kind"] != "program", c["id"]))
            route = "retrieval" if ranked else "none"
        # C354/C184: a tie is decided over the full permitted set before the limit cuts presentation
        eligible_programs = [c for c in ranked if c["kind"] == "program" and c["allowed_for_caller"]]
        ranked = ranked[:limit]
        programs = [c for c in ranked if c["kind"] == "program" and c["allowed_for_caller"]]
        # a ranked program with a visible compatible project the caller may not use is a denial signal, not a match
        denied_programs = [c for c in ranked if c["kind"] == "program" and not c["allowed_for_caller"] and c["_compatible"]]
        ops = [c for c in ranked if c["kind"] == "operation"]
        reasons: list[str] = []
        if programs:
            top = programs[0].get("_score")
            tied = [c for c in eligible_programs if c.get("_score") == top]
            status = "program_match" if len(tied) == 1 or route == "exact" else "ambiguous"
            if denied_programs:
                reasons.append(AUTHZ_DENIED)
        elif ops or denied_programs:
            # a visible operation the caller may not perform is a denial, not a missing program: PROGRAM_REQUIRED
            # would invite generating a program that dispatch must refuse anyway
            eligible = [c for c in ops if c["allowed_for_caller"]]
            if eligible:
                status = "method_only"
                if any(not c["direct_call"] for c in eligible):
                    reasons.append(PROGRAM_REQUIRED)
                if len(eligible) < len(ops) or denied_programs:
                    reasons.append(AUTHZ_DENIED)
            else:
                status = "denied"
                reasons.append(AUTHZ_DENIED)
        else:
            status = "no_match"
        rev = self.catalog.catalog_revision()
        discovery = {
            "schema_version": "1", "request_id": request_id, "status": status,
            "candidates": [{k: c[k] for k in ("id", "kind", "revision", "contract_digest")} for c in ranked],
            "route": route, "freshness": {"catalog_revision": rev, "index_generation": "lexical-" + rev, "checked_at": now()},
            "reason_codes": reasons, "continuation_ref": None,
        }
        DISCOVERY_V1.validate(discovery)
        items = [{k: v for k, v in c.items() if not k.startswith("_")} for c in ranked]
        return {"profile": PROFILE, "discovery": discovery, "items": items}

    def _program_projects(self, actor: Actor, program: dict, visible: set[str]) -> list[str]:
        """Visible projects with a compatible operation for every interface the program requires."""
        req = program["manifest"]["requires"]
        out = []
        for pid in sorted(visible):
            if all(self._resolve(pid, iid, program) is not None for iid in req):
                out.append(pid)
        return out

    def _binding_permitted(
        self, actor: Actor, pid: str, program: dict, *, policy: PolicyPort
    ) -> bool:
        """Every operation the program requires resolves on this project and is permitted for its effect now."""
        for iid in program["manifest"]["requires"]:
            op = self._resolve(pid, iid, program)
            if op is None or not self._may_use(actor, pid, op, policy=policy):
                return False
        return True

    def _policy_allows(
        self,
        actor: Actor,
        pid: str,
        risk: str,
        required_capabilities: tuple[str, ...] = (),
        *,
        policy: PolicyPort,
    ) -> bool:
        pol = policy
        if required_capabilities:
            return pol.allows(
                actor,
                pid,
                risk,
                required_capabilities=required_capabilities,
            )
        return pol.allows(actor, pid, risk)

    def _may_use(
        self, actor: Actor, pid: str, op: dict, *, policy: PolicyPort
    ) -> bool:
        """Effect permission, named capabilities, and for a personal operation, presence of the caller's own
        binding: separate prerequisites, all required. No credential is resolved here; dispatch and release check again."""
        return (
            self._policy_allows(actor, pid, op["exec"]["risk_class"], _required_capabilities(op), policy=policy)
            and has_caller_binding(op, actor)
        )

    def _resolve(self, pid: str, iid: str, program: dict) -> dict | None:
        want = program["manifest"]["interface_signatures"][iid]
        for op in self.catalog.operations([pid]):
            if op["exec"].get("implements") == iid and digest(signature(op["exec"])) == want:
                return op
        return None

    # ================================================================ describe
    def describe(self, actor: Actor, ref: str, sections: list[str] | None = None,
                 acting_role: str | None = None, role_key: str | None = None,
                 chat_session_ref: str | None = None) -> dict:
        role_claim = extract_role_claim(acting_role=acting_role, role_key=role_key, chat_session_ref=chat_session_ref)
        actor, eff_policy, _res = resolve_gateway_context(
            self.role_switch_pep, self.policy, actor, role_claim, operation_id="custodium.describe", risk_class="read"
        )
        if not isinstance(ref, str) or not ref:
            raise CustodiumError(ARGUMENTS_REQUIRED, "id is required", missing=["id"])
        return self._describe_as(actor, ref, sections, eff_policy, eff_policy.visible_projects(actor))

    def _describe_as(self, actor: Actor, ref: str, sections: list[str] | None, eff_policy: PolicyPort, visible: set[str]) -> dict:
        """``describe`` for a caller whose role and visible projects are already resolved."""
        sections = sections or ["summary", "input", "output", "effects"]
        if ":" in ref:
            pid, oid = ref.split(":", 1)
            op = self.catalog.operation(pid, oid) if pid in visible else None
            if op is None:
                raise CustodiumError(NOT_FOUND, "no visible object has this id")
            ex, doc = op["exec"], op["doc"]
            out: dict[str, Any] = {"id": ref, "kind": "operation", "revision": op["version"],
                                   "contract_digest": op["contract_digest"], "doc_digest": op["doc_digest"]}
            if "summary" in sections:
                out["summary"] = {"title": doc["title"], "purpose": doc["purpose"], "description": doc.get("description", ""),
                                  "use_cases": doc.get("use_cases", []), "owner_route": doc.get("owner_route"),
                                  "interface": ex.get("implements"), "direct_call": bool(ex.get("direct_call"))}
            if "input" in sections:
                out["input_schema"] = ex["input_schema"]
                if ex.get("direct_call"):
                    out["execute_template"] = {
                        "mode": "run",
                        "capability_request": {
                            "schema_version": "1",
                            "request_id": "<unique-request-id>",
                            "operation_id": op["operation_id"],
                            "operation_version": op["version"],
                            "contract_digest": op["contract_digest"],
                            "context": {
                                "project_id": pid,
                                "environment": "production",
                                "purpose": "<short reason for this call>",
                            },
                            "input": {},
                            "mandate_ref": None,
                            "trace_id": "<trace-id>",
                        },
                    }
            if "output" in sections:
                out["output_schema"] = ex["output_schema"]
            if "effects" in sections:
                out["effects"] = {"risk_class": ex["risk_class"], "idempotency": ex["idempotency"],
                                  "data_class": ex.get("data_class", "internal"),
                                  "allowed_for_caller": self._may_use(actor, pid, op, policy=eff_policy)}
            if "errors" in sections:
                out["errors"] = ex.get("errors", [])
            return {"profile": PROFILE, "object": out}
        # the right comes before the lookup, so a hidden program takes no longer to refuse than an invented one
        p = self.catalog.program(ref) if eff_policy.allows_program(actor, ref) else None
        if p is None:
            raise CustodiumError(NOT_FOUND, "no visible object has this id")
        m = p["manifest"]
        out = {"id": ref, "kind": "program", "revision": p["revision"], "contract_digest": p["contract_digest"]}
        if "summary" in sections:
            out["summary"] = {"title": m.get("title"), "purpose": m.get("purpose"), "description": m.get("description", ""),
                              "requires": m["requires"],
                              "projects": [pid for pid in self._program_projects(actor, p, visible)
                                           if self._binding_permitted(actor, pid, p, policy=eff_policy)]}
        if "input" in sections:
            out["input_schema"] = m["input_schema"]
        if "output" in sections:
            out["output_schema"] = m["output_schema"]
        if "effects" in sections:
            out["effects"] = {"max_risk_class": m["max_risk_class"], "limits": m["limits"]}
        if "source" in sections:
            out["source"] = p["source"]
            out["code_digest"] = p["code_digest"]
        return {"profile": PROFILE, "object": out}

    def describe_batch(self, actor: Actor, ids: list[str], sections: list[str] | None = None,
                       acting_role: str | None = None, role_key: str | None = None,
                       chat_session_ref: str | None = None) -> dict:
        """Describe up to DESCRIBE_BATCH_MAX_IDS candidates, all read at one catalog revision.

        Every id takes the path of the single form, so the batch shows nothing that form would not. An id refused there
        with NOT_FOUND, hidden or invented alike, is only named in ``missing``; any other refusal fails the whole call.
        So do rights that do not hold until the end: a failed identity check must not name a visible id in ``missing``.
        The byte limit counts the canonical JSON of the result; the text a client receives is larger.
        """
        if not isinstance(ids, list) or not ids or not all(
            isinstance(ref, str) and 1 <= len(ref) <= DESCRIBE_ID_MAX_CHARS for ref in ids
        ):
            raise CustodiumError(INVALID_ARGUMENTS, f"ids must be a non-empty list of ids of 1 to {DESCRIBE_ID_MAX_CHARS} characters")
        wanted = sorted(set(ids))
        if len(wanted) > DESCRIBE_BATCH_MAX_IDS:
            raise CustodiumError(INVALID_ARGUMENTS, f"ids may name at most {DESCRIBE_BATCH_MAX_IDS} distinct ids",
                                 requested=len(wanted), maximum=DESCRIBE_BATCH_MAX_IDS)
        role_claim = extract_role_claim(acting_role=acting_role, role_key=role_key, chat_session_ref=chat_session_ref)
        actor, eff_policy, _res = resolve_gateway_context(
            self.role_switch_pep, self.policy, actor, role_claim, operation_id="custodium.describe", risk_class="read"
        )
        rights = _BatchRights(eff_policy)
        visible = rights.visible_projects(actor)
        for _attempt in range(2):
            revision = self.catalog.catalog_revision()
            objects: list[dict] = []
            missing: list[str] = []
            for ref in wanted:
                try:
                    objects.append(self._describe_as(actor, ref, sections, rights, visible)["object"])
                except CustodiumError as exc:
                    if exc.code != NOT_FOUND:
                        raise
                    missing.append(ref)
            if self.catalog.catalog_revision() == revision:
                break
        else:
            raise CustodiumError(UNAVAILABLE, "the catalog changed while the batch was read; repeat the call")
        result = {"profile": PROFILE, "catalog_revision": revision, "snapshot_digest": digest(objects),
                  "objects": objects, "missing": missing}
        size = len(canonical(result))
        if size > DEFAULT_MAX_RESPONSE_BYTES:
            raise CustodiumError(BUDGET_EXCEEDED, "the batch result exceeds the response byte limit; ask for fewer ids or sections",
                                 limit_name="max_response_bytes", requested=size, maximum=DEFAULT_MAX_RESPONSE_BYTES)
        rights.confirm()
        return result

    # ================================================================ execute
    def execute(self, actor: Actor, req: dict) -> dict:
        if not isinstance(req, dict):
            raise CustodiumError(INVALID_REQUEST, "execute takes an object")
        role_claim = extract_role_claim(req=req)
        req = sanitize_execute_request(req)
        mode = req.get("mode", "run")
        if mode not in MODES:
            raise CustodiumError(INVALID_REQUEST, f"mode must be one of {', '.join(MODES)}")
        if mode in ("status", "resume", "cancel"):
            eff_actor, eff_policy, role_res = resolve_gateway_context(
                self.role_switch_pep, self.policy, actor, role_claim, operation_id=f"custodium.{mode}", risk_class="read"
            )
            inv_id = req.get("invocation_id")
            if not inv_id:
                raise CustodiumError(ARGUMENTS_REQUIRED, "invocation_id is required", missing=["invocation_id"])
            inv = self.catalog.ledger_get(inv_id)
            if inv is None:
                raise CustodiumError(NOT_FOUND, "no visible invocation has this id")
            try:
                check_invocation_owner(
                    inv,
                    caller_actor=eff_actor.principal,
                    caller_parent=role_res.parent_actor if role_res is not None else None,
                )
            except CustodiumError:
                raise CustodiumError(NOT_FOUND, "no visible invocation has this id")
            actor = eff_actor
            self._release_check(actor, inv, policy=eff_policy)
            if mode == "status":
                return self._envelope(inv)
            if mode == "cancel":
                return self._cancel(inv)
            if inv["state"] == "running" and _age_s(inv["updated_at"]) >= STALE_RUNNING_S:
                # The holder has not written for a long time. That is not proof it stopped, so the takeover
                # is a conditional claim: the old holder's next write fails and it cannot dispatch again.
                g = self.catalog.ledger_claim(inv_id, inv["generation"], ("running",), "outcome_unknown",
                                              unknown_dispatched=True)
                inv = self.catalog.ledger_get(inv_id)
                if g is None and inv["state"] == "running":
                    raise CustodiumError(INVOCATION_CLAIMED, "another call holds this invocation", invocation_id=inv_id)
            if inv["state"] != "outcome_unknown":
                return self._envelope(inv)
            return self._resume(actor, inv, policy=eff_policy, role_res=role_res)
        if req.get("capability_request") is not None:
            return self._direct(actor, req, role_claim=role_claim)
        program_id = req.get("program_id")
        if not program_id:
            raise CustodiumError(ARGUMENTS_REQUIRED, "program_id is required", missing=["program_id"])
        p = self.catalog.program(program_id, req.get("revision"))
        prog_risk = "write_irreversible"
        if p is not None:
            m = p["manifest"]
            risks: list[str] = []
            max_rc = m.get("max_risk_class")
            if isinstance(max_rc, str) and max_rc in RISK_ORDER:
                risks.append(max_rc)
            calls = m.get("calls")
            if isinstance(calls, list) and calls:
                for c in calls:
                    risks.append(
                        (self.catalog.operation(c["project_id"], c["operation_id"]) or {}).get("exec", {}).get("risk_class", "write_irreversible")
                    )
            req_ifaces = m.get("requires")
            if isinstance(req_ifaces, list) and req_ifaces:
                all_ops = self.catalog.operations()
                for iface in req_ifaces:
                    matched = [
                        op["exec"].get("risk_class", "write_irreversible")
                        for op in all_ops
                        if op.get("exec", {}).get("implements") == iface
                    ]
                    risks.extend(matched if matched else ["write_irreversible"])
            if risks:
                prog_risk = max(risks, key=lambda r: RISK_ORDER.get(r, 999))
        eff_actor, eff_policy, role_res = resolve_gateway_context(
            self.role_switch_pep, self.policy, actor, role_claim, operation_id=str(program_id), risk_class=prog_risk
        )
        if p is None or not eff_policy.allows_program(eff_actor, program_id):
            raise CustodiumError(NOT_FOUND, "no visible object has this id")
        expected = req.get("expected_contract_digest")
        if mode == "reuse" and not expected:
            raise CustodiumError(ARGUMENTS_REQUIRED, "reuse needs the contract digest the caller already holds",
                                 missing=["expected_contract_digest"])
        if expected and expected != p["contract_digest"]:
            raise CustodiumError(STALE_CONTRACT, "the program contract changed; describe it again",
                                 current_revision=p["revision"], current_contract_digest=p["contract_digest"])
        args = req.get("arguments") or {}
        _admitted(p["manifest"].get("output_schema", {}), program_id + " output")
        _validate_args(p["manifest"]["input_schema"], args, program_id)
        request = {"kind": "program", "program_id": program_id, "revision": p["revision"],
                   "contract_digest": p["contract_digest"], "arguments": args}
        return self._start(eff_actor, request, req.get("idempotency_key"), role_res=role_res, policy=eff_policy)

    def _direct(self, actor: Actor, req: dict, *, role_claim: dict[str, Any] | None = None) -> dict:
        cr = req["capability_request"]
        errs = list(REQUEST_V1.iter_errors(cr))
        if errs:
            raise CustodiumError(INVALID_REQUEST, "capability_request does not match CapabilityRequest v1",
                                 errors=_format_schema_errors(errs))
        pid = cr["context"]["project_id"]
        op = self.catalog.operation(pid, cr["operation_id"])
        op_risk = op["exec"]["risk_class"] if op is not None else "read"
        eff_actor, eff_policy, role_res = resolve_gateway_context(
            self.role_switch_pep, self.policy, actor, role_claim,
            operation_id=str(cr["operation_id"]), risk_class=op_risk,
        )
        if pid not in eff_policy.visible_projects(eff_actor):
            raise CustodiumError(NOT_FOUND, "no visible object has this id")
        if op is None:
            raise CustodiumError(NOT_FOUND, "no visible object has this id")
        if op["version"] != cr["operation_version"] or op["contract_digest"] != cr["contract_digest"]:
            raise CustodiumError(STALE_CONTRACT, "the operation contract changed; describe it again",
                                 current_revision=op["version"], current_contract_digest=op["contract_digest"])
        risk = op["exec"]["risk_class"]
        req_caps = _required_capabilities(op)
        if not self._policy_allows(eff_actor, pid, risk, req_caps, policy=eff_policy):
            # permission is decided before the route: a denied caller must not be told to write a program
            details: dict[str, Any] = {"project_id": pid, "needed": risk, "curator_route": op["doc"].get("owner_route")}
            if req_caps:
                details["required_capabilities"] = list(req_caps)
            raise CustodiumError(AUTHZ_DENIED, f"the caller may not perform {risk} in project {pid}", **details)
        if not has_caller_binding(op, eff_actor):
            # a missing personal binding is a denial too, never PROGRAM_REQUIRED or executable readiness
            raise CustodiumError(AUTHZ_DENIED, "no personal credential binding exists for this caller",
                                 project_id=pid, curator_route=op["doc"].get("owner_route"))
        if not op["exec"].get("direct_call"):
            raise CustodiumError(PROGRAM_REQUIRED, "this operation is reachable only through a registered program")
        # the ledger keeps the arguments of every started call, so an input the card refuses must never start one
        _validate_args(op["exec"]["input_schema"], cr["input"], op["operation_id"])
        _refuse_placeholder(cr["input"], op["operation_id"])
        request = {"kind": "operation", "project_id": pid, "operation_id": op["operation_id"],
                   "revision": op["version"], "contract_digest": op["contract_digest"], "arguments": cr["input"],
                   "v1_request_id": cr["request_id"], "trace_id": cr["trace_id"]}
        return self._start(eff_actor, request, cr.get("idempotency_key") or req.get("idempotency_key"),
                           role_res=role_res, policy=eff_policy)

    def _start(
        self,
        actor: Actor,
        request: dict,
        key: str | None,
        *,
        role_res: RoleResolutionResult | None = None,
        policy: PolicyPort | None = None,
    ) -> dict:
        rdig = digest(request)
        parent_actor = role_res.parent_actor if role_res is not None else None
        role_proof = role_res.role_proof if role_res is not None else None
        if key is not None:
            if not isinstance(key, str) or not 1 <= len(key) <= 256:
                raise CustodiumError(INVALID_REQUEST, "idempotency_key must be a string of 1-256 characters")
            prior = self.catalog.ledger_by_key(actor.principal, key)
            if prior is not None:
                if prior.get("parent_actor") != parent_actor:
                    raise CustodiumError(IDEMPOTENCY_CONFLICT, "this idempotency_key belongs to a different parent principal")
                if prior["request_digest"] != rdig:
                    raise CustodiumError(IDEMPOTENCY_CONFLICT, "this idempotency_key was used for a different request")
                self._release_check(actor, prior, policy=policy)
                if prior["state"] == "outcome_unknown":
                    return self._resume(actor, prior, policy=policy, role_res=role_res)
                return self._envelope(prior, replayed=True)
        inv = {"invocation_id": str(uuid.uuid4()), "actor": actor.principal,
               "parent_actor": parent_actor, "role_proof": role_proof,
               "idempotency_key": key, "request_digest": rdig, "request": request, "state": "running", "steps": []}
        if request["kind"] == "operation":
            # an operation that is gone at this moment is treated as one that keeps nothing
            op = self.catalog.operation(request["project_id"], request["operation_id"])
            inv["digest_only"] = (op is None or op["contract_digest"] != request["contract_digest"]
                                  or _digest_only(op))
        try:
            self.catalog.ledger_create(inv)
        except sqlite3.IntegrityError:
            # a concurrent first request with the same key won the insert: answer as its replay
            return self._start(actor, request, key, role_res=role_res, policy=policy)
        return self._drive(actor, inv, inv["generation"], policy=policy, role_res=role_res)

    def _release_check(self, actor: Actor, inv: dict, *, policy: PolicyPort) -> None:
        """Owning an invocation is not enough: its state and result are released only under current rights.

        A project the caller can no longer see makes the invocation look nonexistent; a visible project
        whose effect was withdrawn answers AUTHZ_DENIED. The stored history itself is never erased.
        """
        pol = policy
        request = inv["request"]
        visible = pol.visible_projects(actor)
        if request["kind"] == "program" and not pol.allows_program(actor, request["program_id"]):
            raise CustodiumError(NOT_FOUND, "no visible invocation has this id")
        op_cache: dict[tuple[str, str], dict | None] = {}

        def _fresh_op(pid: str, oid: str) -> dict | None:
            key = (pid, oid)
            if key not in op_cache:
                op_cache[key] = self.catalog.operation(pid, oid)
            return op_cache[key]

        needs: list[tuple[str, str, tuple[str, ...]]] = []
        for s in inv["steps"]:
            step_op = _fresh_op(s["project_id"], s["operation_id"])
            needs.append((s["project_id"], s["risk_class"], _required_capabilities(step_op)))
        if request["kind"] == "operation":
            op = _fresh_op(request["project_id"], request["operation_id"])
            needs.append((request["project_id"], op["exec"]["risk_class"] if op else "read", _required_capabilities(op)))
        unique_needs = list(dict.fromkeys(needs))
        for pid, _, _ in unique_needs:
            if pid not in visible:
                raise CustodiumError(NOT_FOUND, "no visible invocation has this id")
        checked_allows: set[tuple[str, str, tuple[str, ...]]] = set()
        for pid, risk, req_caps in unique_needs:
            if not self._policy_allows(actor, pid, risk, req_caps, policy=pol):
                details = {"project_id": pid, "needed": risk}
                if req_caps:
                    details["required_capabilities"] = list(req_caps)
                raise CustodiumError(AUTHZ_DENIED, f"the caller may no longer use {risk} results of project {pid}",
                                     **details)
            checked_allows.add((pid, risk, req_caps))
        for s in inv["steps"]:
            step_op = _fresh_op(s["project_id"], s["operation_id"])
            why = self._binding_lost(
                actor,
                s,
                op=step_op,
                policy_allowed=(s["project_id"], s["risk_class"], _required_capabilities(step_op)) in checked_allows,
                policy=pol,
            )
            if why is not None:
                raise CustodiumError(AUTHZ_DENIED, why, project_id=s["project_id"])

    def _cancel(self, inv: dict) -> dict:
        while inv["state"] in ("running", "outcome_unknown"):
            g = self.catalog.ledger_claim(
                inv["invocation_id"], inv["generation"], ("running", "outcome_unknown"), "cancelled",
                unknown_dispatched=True,
                error={"code": "CANCELLED", "message": "cancelled; external effects already applied are not rolled back"})
            inv = self.catalog.ledger_get(inv["invocation_id"])
            if g is not None:
                break
        return self._envelope(inv)

    def _resume(
        self,
        actor: Actor,
        inv: dict,
        *,
        policy: PolicyPort | None = None,
        role_res: RoleResolutionResult | None = None,
    ) -> dict:
        # neither what would be sent again nor an earlier answer a program would be given may be the placeholder
        if ledger_holds_placeholder([inv["request"], inv["steps"]]):
            raise CustodiumError(OUTCOME_UNKNOWN, "this call sent nothing; the earlier attempt may have reached the "
                                 "target. Check there first (for mail: list_sent); send a new request only if it is "
                                 "not there.", invocation_id=inv["invocation_id"])
        if "arguments_digest" in inv["request"]:
            raise CustodiumError(OUTCOME_UNKNOWN, "the ledger keeps no arguments of this call, so it is never sent "
                                 "again; make a new request with a new idempotency_key, or close this one with "
                                 "mode=cancel", invocation_id=inv["invocation_id"])
        g = self.catalog.ledger_claim(inv["invocation_id"], inv["generation"], ("outcome_unknown",), "running")
        if g is None:
            raise CustodiumError(INVOCATION_CLAIMED, "another call resumed or finished this invocation first",
                                 invocation_id=inv["invocation_id"])
        return self._drive(actor, inv, g, policy=policy, role_res=role_res)

    def _drive(
        self,
        actor: Actor,
        inv: dict,
        gen: int,
        *,
        policy: PolicyPort | None = None,
        role_res: RoleResolutionResult | None = None,
    ) -> dict:
        pol = policy or self.policy
        request = inv["request"]
        steps: list[dict] = list(inv["steps"])
        done = {s["call_key"]: s for s in steps}
        inv_id = inv["invocation_id"]

        def earlier_lost() -> tuple[str, str] | None:
            """(reason, project) for the first succeeded step of this program whose answer may no longer be used.
            A replayed step is included: its stored answer is not handed back to the program either."""
            for earlier in steps:
                if earlier["state"] == "succeeded":
                    why = self._binding_lost(actor, earlier, policy=pol)
                    if why is not None:
                        return why, earlier["project_id"]
            return None

        def call_one(call: dict, call_key: str, allowed_ifaces: list[str] | None, program: dict | None) -> Any:
            pid = call.get("project_id")
            args = call.get("args") or {}
            visible = pol.visible_projects(actor)
            if not isinstance(pid, str) or pid not in visible:
                raise CustodiumError(NOT_FOUND, "a planned call names a project that is not visible")
            if program is not None:
                # C201: the enclosing program grant is checked again before every planned call, not only at admission.
                if not pol.allows_program(actor, request["program_id"]):
                    raise CustodiumError(NOT_FOUND, "no visible object has this id")
                # C515-2: an answer recorded before a revoke, remap or withdrawn right is a receipt, not an input.
                # Once any earlier step no longer matches what is published, the program dispatches nothing more,
                # so no later call can carry that answer; the final release check withholds the rest.
                lost = earlier_lost()
                if lost is not None:
                    raise CustodiumError(AUTHZ_DENIED, f"{lost[0]}; the program dispatches no further call",
                                         project_id=lost[1])
                iid = call.get("interface")
                if iid not in (allowed_ifaces or []):
                    raise CustodiumError(INCOMPATIBLE_OPERATION, f"program did not declare interface {iid!r}")
                op = self._resolve(pid, iid, program)
                if op is None:
                    raise CustodiumError(INCOMPATIBLE_OPERATION,
                                         f"project {pid} has no current operation compatible with {iid}", project_id=pid)
            else:
                op = self.catalog.operation(pid, call["operation_id"])
                if op is None:
                    raise CustodiumError(NOT_FOUND, "no visible object has this id")
                if op["contract_digest"] != request["contract_digest"]:
                    raise CustodiumError(STALE_CONTRACT, "the operation contract changed before dispatch",
                                         current_contract_digest=op["contract_digest"])
            risk = op["exec"]["risk_class"]
            req_caps = _required_capabilities(op)
            if role_res is not None and role_res.role_proof == "claimed" and risk != "read":
                raise CustodiumError(AUTHZ_DENIED, f"claimed role may only perform read operations, not {risk}",
                                     project_id=pid, needed=risk)
            if not self._policy_allows(actor, pid, risk, req_caps, policy=pol):
                details = {"project_id": pid, "needed": risk, "curator_route": op["doc"].get("owner_route")}
                if req_caps:
                    details["required_capabilities"] = list(req_caps)
                raise CustodiumError(AUTHZ_DENIED, f"the caller may not perform {risk} in project {pid}", **details)
            _admitted(op["exec"].get("output_schema", {}), op["operation_id"] + " output")  # before any dispatch
            _validate_args(op["exec"]["input_schema"], args, op["operation_id"])
            _refuse_placeholder(args, op["operation_id"])
            if program is not None and _digest_only(op):
                # a program's arguments and earlier answers are stored while it runs, so the text would be kept
                raise CustodiumError(INVALID_REQUEST, f"{op['operation_id']} is reachable only by a direct call")
            # refuses a caller without its own binding before any dispatch. The binding is part of the executable
            # contract digest, so the call-key rule below already stops a remapped resume from dispatching.
            bind = caller_binding(op, actor)
            prev = done.get(call_key)
            if prev is not None:
                # A call key keeps the binding it was first dispatched with: the same operation, executable
                # contract (adapter, retry semantics) and arguments. A rebinding is never dispatched in its place.
                same = (prev["project_id"], prev["operation_id"], prev["contract_digest"], prev["args_digest"]) == (
                    pid, op["operation_id"], op["contract_digest"], digest(args))
                if prev["state"] == "succeeded":
                    if not same:
                        raise CustodiumError(STALE_CONTRACT, "an operation or its arguments changed during a resumed invocation")
                    return prev["_result"]
                if not same:
                    raise CustodiumError(OUTCOME_UNKNOWN, "the call whose outcome is unknown now resolves to a different "
                                         "operation, contract or arguments; nothing was dispatched", invocation_id=inv_id)
            adapter = self.adapters.get(op["exec"]["adapter"]["kind"])
            if adapter is None:
                raise CustodiumError(UNAVAILABLE, "no adapter is bound for this operation")
            ctx = CallContext(actor=actor, invocation_id=inv_id, call_key=call_key, secrets=self.secrets)
            step = {"call_key": call_key, "project_id": pid, "operation_id": op["operation_id"],
                    "contract_digest": op["contract_digest"], "args_digest": digest(args), "risk_class": risk,
                    "_binding": bind["fingerprint"] if bind else None, "state": "dispatched", "at": now()}
            if prev is not None:  # a step whose outcome was unknown: replace it, never duplicate it
                steps[:] = [s for s in steps if s["call_key"] != call_key]
            steps.append(step)
            done[call_key] = step
            # the pre-dispatch write is the fence: a holder that lost its claim fails here and never dispatches
            self.catalog.ledger_update(inv_id, gen, state="running", steps=_store_steps(steps))
            # C58-1: the snapshot above was read before the fence; re-read what is published now. Nothing is sent
            # in this attempt on a change. This narrows the window to the request itself; it is not atomic
            # cancellation. A resumed write keeps its earlier possible effect.
            # C199/C62: an earlier answer of this program that lost its binding or right during this fence stops
            # this dispatch too, so the request cannot carry it.
            cur = self.catalog.operation(pid, op["operation_id"])
            why, why_pid = self._binding_lost(actor, step, op=cur, policy=pol), pid
            if program is not None and not pol.allows_program(actor, request["program_id"]):
                step["state"] = "outcome_unknown" if prev is not None and risk != "read" else "failed"
                raise CustodiumError(NOT_FOUND, "no visible object has this id")  # C201: grant withdrawn during the fence
            if why is None and program is not None:
                lost = earlier_lost()
                if lost is not None:
                    why, why_pid = f"{lost[0]}; the program dispatches no further call", lost[1]
            if why is not None or cur is None or cur["contract_digest"] != step["contract_digest"]:
                step["state"] = "outcome_unknown" if prev is not None and risk != "read" else "failed"
                if why is not None:
                    raise CustodiumError(AUTHZ_DENIED, f"{why}; nothing was sent", project_id=why_pid)
                raise CustodiumError(STALE_CONTRACT, "the operation contract changed before dispatch; nothing was sent",
                                     project_id=pid)
            if prev is not None:
                idem = op["exec"]["idempotency"]
                if idem == "reconcile_only":
                    try:
                        found, result = adapter.reconcile(op, args, ctx)
                    except CustodiumError:
                        step["state"] = "outcome_unknown"  # a failed lookup settles nothing about the original call
                        raise
                    except Exception:
                        step["state"] = "outcome_unknown"
                        raise CustodiumError(OUTCOME_UNKNOWN, "reconciliation did not answer; the write was not repeated",
                                             invocation_id=inv_id) from None
                    if not found:
                        step["state"] = "outcome_unknown"
                        raise CustodiumError(OUTCOME_UNKNOWN, "reconciliation found no record; the write was not repeated",
                                             invocation_id=inv_id)
                    return self._record(step, op, result, inv_id, reconciled=True)
                if idem not in ("target_key", "read_only"):
                    step["state"] = "outcome_unknown"
                    raise CustodiumError(OUTCOME_UNKNOWN, "the operation has no idempotency or reconciliation; not retried",
                                         invocation_id=inv_id)
            try:
                result = adapter.invoke(op, args, ctx)
            except OutcomeUnknown:
                step["state"] = "outcome_unknown"
                raise CustodiumError(OUTCOME_UNKNOWN, "the target may have applied the call; use mode=resume",
                                     invocation_id=inv_id) from None
            except CustodiumError:
                # A CustodiumError from an adapter asserts that the target did not apply THIS attempt. It says
                # nothing about an earlier attempt under the same call key, so a refused retry keeps the
                # earlier possible effect until the target settles the original key.
                step["state"] = "outcome_unknown" if prev is not None and risk != "read" else "failed"
                raise
            except Exception:
                # any other failure after dispatch is ambiguous: the call may have reached the target
                step["state"] = "outcome_unknown"
                raise CustodiumError(OUTCOME_UNKNOWN, "the adapter failed after dispatch; the target may have applied "
                                     "the call; use mode=resume", invocation_id=inv_id) from None
            return self._record(step, op, result, inv_id)

        try:
            if request["kind"] == "operation":
                result = call_one({"project_id": request["project_id"], "operation_id": request["operation_id"],
                                   "args": request["arguments"]}, f"{inv_id}:0:0", None, None)
            else:
                if not pol.allows_program(actor, request["program_id"]):
                    raise CustodiumError(NOT_FOUND, "no visible object has this id")
                p = self.catalog.program(request["program_id"], request["revision"])
                if p is None or p["contract_digest"] != request["contract_digest"]:
                    raise CustodiumError(STALE_CONTRACT, "the program revision is no longer current")
                m = p["manifest"]
                lim = Limits(**{k: m["limits"][k] for k in ("max_calls", "wall_time_ms", "memory_mib", "max_output_bytes")})
                rounds = {"n": 0}

                def dispatch(calls: list[dict]) -> list[Any]:
                    r = rounds["n"]
                    rounds["n"] += 1
                    out = []
                    for i, c in enumerate(calls):
                        if not isinstance(c, dict):
                            raise CustodiumError(INVALID_REQUEST, "a planned call must be an object")
                        out.append(call_one(c, f"{inv_id}:{r}:{i}", m["requires"], p))
                    return out

                result = run_program(p["source"], request["arguments"], lim, dispatch, RunTrace())
                _validate_args(m["output_schema"], result, request["program_id"] + " output")
        except CustodiumError as exc:
            if exc.code == INVOCATION_CLAIMED:
                raise  # the new holder owns the record now
            # The terminal state follows the step evidence, not the error code: a call that may have applied
            # keeps the invocation resumable whatever error ended this attempt.
            state = "outcome_unknown" if any(s["state"] in ("dispatched", "outcome_unknown") for s in steps) else "failed"
            if exc.code in (AUTHZ_DENIED, NOT_FOUND):
                # a denial stops the caller and discloses nothing more than the invocation it already holds
                self.catalog.ledger_update(inv_id, gen, state=state, steps=_store_steps(steps),
                                           error=_kept_error(inv, exc.to_dict()))
                exc.details.setdefault("invocation_id", inv_id)
                raise
            if state == "outcome_unknown" and exc.code != OUTCOME_UNKNOWN:
                # The outer code states the invocation, not the attempt: a client that reads only the code must
                # see that an earlier call may have applied and must check or resume this invocation, never
                # start a new one. The attempt's own error stays available as a diagnostic.
                attempt = {"code": exc.code, "message": exc.message}
                exc = CustodiumError(OUTCOME_UNKNOWN, f"this attempt ended with {attempt['code']}; an earlier call of "
                                     "this invocation may have applied; use mode=status or mode=resume",
                                     attempt_error=attempt)
            self.catalog.ledger_update(inv_id, gen, state=state, steps=_store_steps(steps),
                                       error=_kept_error(inv, exc.to_dict()))
            # a failed invocation is not a zero-effect receipt: name it and what it may have changed
            exc.details.setdefault("invocation_id", inv_id)
            exc.details["effects"] = _effects(steps)
            raise exc
        stored_steps = _store_steps(steps)
        self.catalog.ledger_update(inv_id, gen, state="succeeded", steps=stored_steps, result=result)
        inv_done = {
            "invocation_id": inv_id,
            "actor": actor.principal,
            # the same arguments_digest as status and a replay show
            "request": (dict(ledger_scrub(request), arguments_digest=digest(request["arguments"]))
                        if inv.get("digest_only") else ledger_scrub(request)),
            "state": "succeeded",
            "steps": stored_steps,
            "result": result,
            "error": None,
            "generation": gen,
        }
        # the effects are recorded; the result is released only under the caller's rights at this moment
        self._release_check(actor, inv_done, policy=pol)
        return self._envelope(inv_done)

    def _binding_lost(
        self,
        actor: Actor,
        step: dict,
        *,
        op: Any = _UNSET,
        policy_allowed: bool = False,
        policy: PolicyPort,
    ) -> str | None:
        """Why a recorded step's answer may no longer be used or released for this caller, or None.

        The same per-step rule serves the release check and a running program: the operation is still published,
        the caller still holds the effect, a step made without a binding is not relabelled once the operation is
        personal, and a personal step's binding fingerprint is unchanged. A contract change that leaves all of these
        (a reference rename, another caller's entry) does not invalidate an answer already received."""
        if op is _UNSET:
            op = self.catalog.operation(step["project_id"], step["operation_id"])
        if op is None:
            # a retired project or an operation dropped from its card: current authorization can no longer be
            # established, so retirement never reopens a result. Release of historical results needs an explicit
            # governed policy, which does not exist yet.
            return "the operation that made this result is no longer published; the result is not released"
        if not policy_allowed and not self._policy_allows(
            actor,
            step["project_id"],
            step["risk_class"],
            _required_capabilities(op),
            policy=policy,
        ):
            return f"the caller may no longer use {step['risk_class']} results of project {step['project_id']}"
        if step.get("_binding") is None:
            if is_personal(op):
                # a result made without a personal binding (a shared credential, or before the operation became
                # personal) is never relabelled as personally scoped; the receipt is kept
                return ("this result was made without a personal credential binding and the operation now requires "
                        "one; it is not released")
            return None
        try:
            current = caller_binding(op, actor)
        except CustodiumError:
            current = None
        if current is None or current["fingerprint"] != step["_binding"]:
            return "the caller's credential binding changed; results made under the earlier binding are not released"
        return None

    def _record(self, step: dict, op: dict, result: Any, inv_id: str, reconciled: bool = False) -> Any:
        try:
            # the explicit 2020-12 class and the closed registry; jsonschema.validate chose the class from $schema
            # and fetched unknown references. A schema refused here (only a legacy row can reach this after the
            # pre-dispatch check) keeps the same effect handling as a malformed answer.
            errors = next(
                schemas.admitted_validator(
                    op["exec"]["output_schema"],
                    f"{op['operation_id']} output: the stored schema is no longer admitted;",
                    UNAVAILABLE,
                ).iter_errors(result),
                None,
            )
        except CustodiumError:
            errors = "policy"
        if errors is not None:
            step["response_digest"] = digest(result)
            step["response_valid"] = False
            why = ("the stored output schema is no longer admitted, so the answer cannot be checked" if errors == "policy"
                   else "the target answered outside the declared output schema")
            if op["exec"]["risk_class"] == "read":
                step["state"] = "failed"
                raise CustodiumError(UPSTREAM_ERROR, why) from None
            # A malformed or uncheckable answer does not show that a write was not applied. Keep it as an unknown
            # effect; the raw answer is neither stored nor released.
            step["state"] = "outcome_unknown"
            raise CustodiumError(OUTCOME_UNKNOWN, f"{why}; the write's effect may have applied",
                                 invocation_id=inv_id) from None
        step["state"] = "succeeded"
        step["result_digest"] = digest(result)
        step["_result"] = result
        if reconciled:
            step["reconciled"] = True
        return result

    def _envelope(self, inv: dict, replayed: bool = False) -> dict:
        hidden = ("arguments", "arguments_digest", "arguments_bytes")
        out = {"profile": PROFILE, "invocation_id": inv["invocation_id"], "state": inv["state"],
               "request": {k: v for k, v in inv["request"].items() if k not in hidden},
               "arguments_digest": inv["request"].get("arguments_digest") or digest(inv["request"].get("arguments")),
               "evidence": _public_steps(inv["steps"])}
        if replayed:
            out["replayed"] = True
        if inv["state"] == "succeeded":
            out["result"] = inv["result"]
        if inv.get("error"):
            out["error"] = inv["error"]
        out["effects"] = _effects(inv["steps"])
        return out


def _effects(steps: list[dict]) -> dict:
    """Coarse effect classes by call key: applied (a write answered), possible (intent committed, outcome
    unknown) and none (reads, and writes the target refused). An empty "possible" list is not proof of
    zero effect outside the recorded steps."""
    out: dict[str, list[str]] = {"applied": [], "possible": [], "none": []}
    for s in steps:
        if s.get("risk_class") == "read" or s["state"] == "failed":
            out["none"].append(s["call_key"])
        elif s["state"] == "succeeded":
            out["applied"].append(s["call_key"])
        else:
            out["possible"].append(s["call_key"])
    return out


def _public_steps(steps: list[dict]) -> list[dict]:
    """Redacted evidence: digests and states only, never arguments or results."""
    return [{k: v for k, v in s.items() if not k.startswith("_")} for s in steps]


def _store_steps(steps: list[dict]) -> list[dict]:
    """Steps kept in the ledger, including results needed to resume without repeating a call."""
    return [dict(s) for s in steps]
