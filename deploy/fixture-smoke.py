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


def ok_read(r: dict) -> bool:
    # the bundled fixture projects each hold open items, so an empty answer is a failure, not a pass
    return r["is_error"] is False and r["state"] == "succeeded" and bool(r["invocation_id"]) and r["titles"] > 0


def main() -> int:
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
