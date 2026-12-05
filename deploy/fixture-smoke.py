"""Check a served fixture instance through a real MCP client and write a receipt.

Usage: python fixture-smoke.py <token file> <base url> <expected revision> <receipt out>

Checks, all required:
- /health reports the expected revision;
- a request without a token is refused (401);
- tools/list returns exactly custodium.search, custodium.describe and custodium.execute;
- custodium.search for a titles program returns items.titles as a candidate;
- custodium.describe of items.titles returns a contract digest equal to the one search reported;
- a permitted fixture read (items.titles on demo-work, run with that digest) succeeds;
- a warm reuse of the same contract on the second fixture project (demo-notes) succeeds;
- a write (items.add on demo-work, fresh idempotency key) is refused with AUTHZ_DENIED, because the token may
  only read; a reused key would replay the stored record instead of asking the policy again.
The receipt holds no token, path or host detail.

Host extension mode: python fixture-smoke.py --extension <release config dir> <base url> <public out> <private out>

Runs the checks a host-local extension declares (config/extension/extension.json), each as the actor it names with
that actor's own token, as a direct operation call. The public block holds positions and predicate outcomes only:
no value read from the target, no name. The private file also holds values, actors and operations and stays on the
host. Never part of the delivery verdict. The whole run shares one time budget (CUSTODIUM_EXTENSION_BUDGET_S,
default 30): a check that passes it is "timed_out", the ones after it are "not_run", and the block says "partial".
An integer check is ok from integer_min alone; "stable" is reported beside it and is required only when the check
declares "stable": true. A stable count is evidence of an unchanged count, not by itself of a read that consumed
nothing: new items can arrive between two calls.
"""

import asyncio
import json
import sys
import urllib.error
import urllib.request
import uuid

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

EXPECTED_TOOLS = ["custodium.describe", "custodium.execute", "custodium.search"]


def http_status(url: str) -> int:
    try:
        with urllib.request.urlopen(urllib.request.Request(url, method="POST", data=b"{}"), timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


async def run(token: str, base: str) -> dict:
    out: dict = {}
    async with streamablehttp_client(base + "/mcp", headers={"Authorization": "Bearer " + token}) as (r, w, _):
        async with ClientSession(r, w) as s:
            await s.initialize()
            out["tools"] = sorted(t.name for t in (await s.list_tools()).tools)
            found = await s.call_tool("custodium.search", {"query": "titles", "kinds": ["program"], "limit": 5})
            disc = json.loads(found.content[0].text)["discovery"] if not found.isError else {}
            cand = {c["id"]: c for c in disc.get("candidates", [])}
            out["search"] = {"is_error": found.isError, "status": disc.get("status"), "candidates": len(cand),
                             "has_items_titles": "items.titles" in cand}
            desc = await s.call_tool("custodium.describe", {"id": "items.titles", "sections": ["summary", "input"]})
            obj = json.loads(desc.content[0].text)["object"] if not desc.isError else {}
            held = obj.get("contract_digest")
            out["describe"] = {"is_error": desc.isError, "contract_digest": held,
                               "matches_search": held is not None and held == cand.get("items.titles", {}).get("contract_digest"),
                               "has_input_schema": "input_schema" in obj}

            async def titles(mode: str, project: str) -> dict:
                r = await s.call_tool("custodium.execute", {
                    "mode": mode, "program_id": "items.titles", "expected_contract_digest": held,
                    "arguments": {"project_id": project, "state": "open", "limit": 3}})
                b = json.loads(r.content[0].text) if not r.isError else {}
                return {"is_error": r.isError, "state": b.get("state"), "invocation_id": b.get("invocation_id"),
                        "titles": len((b.get("result") or {}).get("titles", []))}

            out["permitted_read"] = await titles("run", "demo-work")
            out["warm_reuse"] = await titles("reuse", "demo-notes")
            write = await s.call_tool("custodium.execute", {
                "program_id": "items.add", "idempotency_key": "fixture-smoke-" + uuid.uuid4().hex,
                "arguments": {"project_id": "demo-work", "title": "must not be written"}})
            text = write.content[0].text
            # the MCP SDK prefixes tool errors with "Error executing tool <name>: "
            err = json.loads(text[text.index("{"):]).get("error", {}) if write.isError and "{" in text else {}
            out["denied_write"] = {"is_error": write.isError, "code": err.get("code"),
                                   "discloses_effects": "effects" in (err.get("details") or {})}
    return out


MAX_EXTENSION_CHECKS = 16


async def extension_check(base: str, token: str, check: dict) -> dict:
    """One declared check. outcome: equals_expected | differs | integer | not_integer | error | capture_failed."""
    ref = f"{check['project_id']}:{check['operation_id']}"
    expect, values = check.get("expect") or {}, []
    async with streamablehttp_client(base + "/mcp", headers={"Authorization": "Bearer " + token}) as (r, w, _):
        async with ClientSession(r, w) as s:
            await s.initialize()
            desc = await s.call_tool("custodium.describe", {"id": ref, "sections": ["summary"]})
            if desc.isError:
                return {"ok": False, "outcome": "error", "stage": "describe"}
            obj = json.loads(desc.content[0].text)["object"]
            for _ in range(max(1, min(int(check.get("repeat", 1)), 3))):
                res = await s.call_tool("custodium.execute", {"capability_request": {
                    "schema_version": "1", "request_id": "ext-" + uuid.uuid4().hex, "operation_id": check["operation_id"],
                    "operation_version": obj["revision"], "contract_digest": obj["contract_digest"],
                    "trace_id": "ext-" + uuid.uuid4().hex, "mandate_ref": None, "input": {},
                    "context": {"project_id": check["project_id"], "environment": "test",
                                "purpose": "fixture host extension check"}}})
                text = res.content[0].text
                if res.isError:
                    err = json.loads(text[text.index("{"):]).get("error", {}) if "{" in text else {}
                    return {"ok": False, "outcome": "error", "stage": "execute", "error_code": err.get("code"),
                            "_private": str(err.get("message"))[:300]}
                values.append(json.loads(text).get("result"))
    if "equals" in expect:
        same = all(v == expect["equals"] for v in values)
        return {"ok": same, "outcome": "equals_expected" if same else "differs", "calls": len(values)}
    ints = all(isinstance(v, int) and not isinstance(v, bool) for v in values)
    if not ints:
        return {"ok": False, "outcome": "not_integer", "calls": len(values)}
    stable = len(set(values)) == 1
    floor = all(v >= int(expect.get("integer_min", 0)) for v in values)
    return {"ok": floor and (stable or expect.get("stable") is not True), "outcome": "integer", "calls": len(values),
            "stable": stable, "stable_required": expect.get("stable") is True, "_values": values}


def extension_main(cfg: str, base: str, public_out: str, private_out: str) -> int:
    import math
    import os
    import time
    ext = json.load(open(os.path.join(cfg, "extension", "extension.json")))
    try:
        budget = float(os.environ.get("CUSTODIUM_EXTENSION_BUDGET_S", "30"))
    except ValueError:
        budget = 30.0
    # not a number passes every comparison as false, so it would pass the clamp and end as invalid JSON in the receipt
    budget = min(max(budget, 1.0), 120.0) if math.isfinite(budget) else 30.0
    # A caller that already spent part of the budget passes the absolute deadline (CLOCK_MONOTONIC seconds). It can
    # only shorten the run: a later, missing or non-finite value leaves the deadline of the budget alone.
    deadline, public, private, spent = time.monotonic() + budget, [], [], False
    try:
        given = float(os.environ.get("CUSTODIUM_EXTENSION_DEADLINE_MONO", "nan"))
    except ValueError:
        given = math.nan
    if math.isfinite(given):
        deadline = min(deadline, given)
    for n, check in enumerate((ext.get("checks") or [])[:MAX_EXTENSION_CHECKS]):
        left = deadline - time.monotonic()
        if spent or left <= 0:
            spent, got = True, {"ok": False, "outcome": "not_run"}
        else:
            try:
                token = open(os.path.join(cfg, "token." + check["actor"])).read().strip()
                got = asyncio.run(asyncio.wait_for(extension_check(base, token, check), left))
            except (asyncio.TimeoutError, TimeoutError):
                spent, got = True, {"ok": False, "outcome": "timed_out"}
            except BaseException as exc:  # noqa: BLE001 - a check that could not be captured is its own outcome
                if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                    raise
                # a cancelled transport can surface the budget as another error: the clock decides which it was
                if time.monotonic() >= deadline:
                    spent, got = True, {"ok": False, "outcome": "timed_out"}
                else:
                    got = {"ok": False, "outcome": "capture_failed", "error_type": type(exc).__name__, "_private": str(exc)[:300]}
        detail, values = got.pop("_private", None), got.pop("_values", None)   # text and target values stay on the host
        public.append({"n": n, **got})
        got = {**got, **({"detail": detail} if detail else {}), **({"values": values} if values is not None else {})}
        private.append({"n": n, "actor": check.get("actor"), "operation": f"{check.get('project_id')}:{check.get('operation_id')}",
                        "expect": check.get("expect"), **got})
    for path, rows in ((public_out, public), (private_out, private)):
        with open(path, "w") as f:
            json.dump({"ran": True, "checks": rows, "ok": bool(rows) and all(r["ok"] for r in rows),
                       "partial": spent, "budget_s": budget}, f, indent=1, sort_keys=True)
    return 0


def ok_read(r: dict) -> bool:
    # the bundled fixture projects each hold open items, so an empty answer is a failure, not a pass
    return r["is_error"] is False and r["state"] == "succeeded" and bool(r["invocation_id"]) and r["titles"] > 0


def main() -> int:
    if sys.argv[1:2] == ["--extension"]:
        return extension_main(*sys.argv[2:6])
    token_file, base, revision, receipt = sys.argv[1:5]
    token = open(token_file).read().strip()
    with urllib.request.urlopen(base + "/health", timeout=5) as r:
        health = json.load(r)
    res = {"revision_expected": revision, "health_revision": health.get("revision"),
           "health_profile": health.get("profile"), "unauthenticated_status": http_status(base + "/mcp")}
    res.update(asyncio.run(run(token, base)))
    res["checks"] = {
        "revision": res["health_revision"] == revision,
        "unauthenticated_refused": res["unauthenticated_status"] == 401,
        "three_tools": res["tools"] == EXPECTED_TOOLS,
        "search": res["search"]["is_error"] is False and res["search"]["status"] == "program_match"
                  and res["search"]["has_items_titles"],
        "describe": res["describe"]["is_error"] is False and res["describe"]["matches_search"] and res["describe"]["has_input_schema"],
        "permitted_read": ok_read(res["permitted_read"]),
        "warm_reuse": ok_read(res["warm_reuse"])
                      and res["warm_reuse"]["invocation_id"] != res["permitted_read"]["invocation_id"],
        "denied_write": res["denied_write"]["is_error"] is True and res["denied_write"]["code"] == "AUTHZ_DENIED"
                        and not res["denied_write"]["discloses_effects"],
    }
    res["ok"] = all(res["checks"].values())
    with open(receipt, "w") as f:
        json.dump(res, f, indent=1, sort_keys=True)
    if not res["ok"]:
        print(json.dumps(res, indent=1, sort_keys=True), file=sys.stderr)
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
