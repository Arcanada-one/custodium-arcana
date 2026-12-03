"""Check a served fixture instance through a real MCP client and write a receipt.

Usage: python fixture-smoke.py <token file> <base url> <expected revision> <receipt out>

Checks, all required:
- /health reports the expected revision;
- a request without a token is refused (401);
- tools/list returns exactly custodium.search, custodium.describe and custodium.execute;
- a permitted fixture read (items.titles on demo-work) succeeds;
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
            read = await s.call_tool("custodium.execute", {
                "program_id": "items.titles", "arguments": {"project_id": "demo-work", "state": "open", "limit": 3}})
            body = json.loads(read.content[0].text)
            out["permitted_read"] = {"is_error": read.isError, "state": body.get("state"),
                                     "titles": len((body.get("result") or {}).get("titles", []))}
            write = await s.call_tool("custodium.execute", {
                "program_id": "items.add", "idempotency_key": "fixture-smoke-" + uuid.uuid4().hex,
                "arguments": {"project_id": "demo-work", "title": "must not be written"}})
            text = write.content[0].text
            # the MCP SDK prefixes tool errors with "Error executing tool <name>: "
            err = json.loads(text[text.index("{"):]).get("error", {}) if write.isError and "{" in text else {}
            out["denied_write"] = {"is_error": write.isError, "code": err.get("code"),
                                   "discloses_effects": "effects" in (err.get("details") or {})}
    return out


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
        "permitted_read": res["permitted_read"]["is_error"] is False and res["permitted_read"]["state"] == "succeeded",
        "denied_write": res["denied_write"]["code"] == "AUTHZ_DENIED" and not res["denied_write"]["discloses_effects"],
    }
    res["ok"] = all(res["checks"].values())
    with open(receipt, "w") as f:
        json.dump(res, f, indent=1, sort_keys=True)
    if not res["ok"]:
        print(json.dumps(res, indent=1, sort_keys=True), file=sys.stderr)
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
