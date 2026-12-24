"""MCP surface: exactly three tools over the governed core, plus a standalone HTTP app."""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import json
import os
from collections.abc import Mapping
from typing import Annotated, Any, Callable, Literal

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from pydantic import Field, StrictInt
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from . import PROFILE, TOOL_NAMES, __version__
from .errors import CustodiumError
from .gateway import Gateway
from .ports import Actor, AuthPort

INSTRUCTIONS = (
    "Custodium exposes registered project operations and reusable parameterized programs through three tools. "
    "custodium.search finds candidates you are allowed to see; custodium.describe expands selected contract sections "
    "(including execute_template for direct-call operations); "
    "custodium.execute runs a program (program_id + arguments) OR a direct-call operation (capability_request matching CapabilityRequest v1: "
    "schema_version='1', request_id, operation_id [bare, without project prefix], operation_version, contract_digest, "
    "context={project_id, environment, purpose}, input, mandate_ref [string or null], trace_id), and handles status, resume and cancel. "
    "A warm call needs one execute with the contract digest you already hold. Your identity comes from the connection, never from arguments."
)

_actor: contextvars.ContextVar[Actor | None] = contextvars.ContextVar("custodium_actor", default=None)


def current_actor() -> Actor | None:
    return _actor.get()


def build_mcp(gateway: Gateway, actor_of: Callable[[], Actor | None] = current_actor, *,
              path: str = "/mcp", name: str = "custodium") -> FastMCP:
    mcp = FastMCP(
        name=name,
        instructions=INSTRUCTIONS,
        streamable_http_path=path,
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )

    def who() -> Actor:
        a = actor_of()
        if a is None:
            raise ToolError(json.dumps({"code": "UNAUTHENTICATED", "message": "no verified caller identity"}))
        return a

    async def call(fn: Callable[..., Any], *args: Any) -> Any:
        try:
            return await asyncio.to_thread(fn, *args)
        except CustodiumError as exc:
            raise ToolError(json.dumps({"profile": PROFILE, "error": exc.to_dict()})) from None

    async def search(
        query: Annotated[str, Field(description="What you need, in words, or an exact candidate id.", min_length=1, max_length=2000)],
        kinds: Annotated[list[Literal["program", "operation"]] | None, Field(description="Restrict to programs or operations.")] = None,
        project_ids: Annotated[list[str] | None, Field(description="Restrict to these project ids.", max_length=32)] = None,
        limit: Annotated[int, Field(ge=1, le=32)] = 10,
        acting_role: Annotated[str | None, Field(max_length=128)] = None,
        role_key: Annotated[str | None, Field(max_length=256)] = None,
        chat_session_ref: Annotated[str | None, Field(max_length=128)] = None,
    ) -> dict:
        a = who()
        return await call(gateway.search, a, query, kinds, project_ids, limit, acting_role, role_key, chat_session_ref)

    async def describe(
        id: Annotated[str | None, Field(description="A candidate id from search: a program id, or project_id:operation_id.", min_length=1, max_length=300)] = None,
        sections: Annotated[list[Literal["summary", "input", "output", "effects", "errors", "source"]] | None,
                            Field(description="Sections to return; default summary, input, output, effects.")] = None,
            acting_role: Annotated[str | None, Field(max_length=128)] = None,
        role_key: Annotated[str | None, Field(max_length=256)] = None,
        chat_session_ref: Annotated[str | None, Field(max_length=128)] = None,
        # the gateway checks count and length, because duplicates do not count towards the limit
        ids: Annotated[list[str] | None, Field(description="Instead of id: 1 to 16 distinct candidate ids, each 1 to 300 characters.")] = None,
    ) -> dict:
        a = who()
        if ids is None:
            return await call(gateway.describe, a, id, sections, acting_role, role_key, chat_session_ref)
        if id is not None:
            raise ToolError(json.dumps({"profile": PROFILE, "error": {"code": "ARGUMENTS_REQUIRED", "message": "pass either id or ids, not both"}}))
        return await call(gateway.describe_batch, a, ids, sections, acting_role, role_key, chat_session_ref)

    async def execute(
        mode: Annotated[Literal["run", "reuse", "status", "resume", "cancel"], Field(description="run or reuse a program; status, resume or cancel an invocation.")] = "run",
        program_id: Annotated[str | None, Field(max_length=128)] = None,
        revision: Annotated[str | StrictInt | None, Field(description="Program revision string (e.g. '2'); integers are coerced to string.")] = None,
        arguments: Annotated[dict[str, Any] | None, Field(description="Typed program arguments, validated against its input schema.")] = None,
        expected_contract_digest: Annotated[str | None, Field(description="The contract digest you hold; a changed contract returns STALE_CONTRACT.", max_length=80)] = None,
        idempotency_key: Annotated[str | None, Field(min_length=1, max_length=256)] = None,
        invocation_id: Annotated[str | None, Field(max_length=64)] = None,
        capability_request: Annotated[dict[str, Any] | None, Field(
            description=(
                "CapabilityRequest v1 for a direct-call operation (call custodium.describe first to get execute_template). "
                "Required keys: schema_version ('1'), request_id, operation_id (bare op id without project_id prefix), "
                "operation_version, contract_digest, context ({project_id, environment: 'production'|'test', purpose}), "
                "input (object), mandate_ref (string or null), trace_id. Optional: idempotency_key."
            )
        )] = None,
        acting_role: Annotated[str | None, Field(max_length=128)] = None,
        role_key: Annotated[str | None, Field(max_length=256)] = None,
        chat_session_ref: Annotated[str | None, Field(max_length=128)] = None,
    ) -> dict:
        a = who()
        norm_revision: str | None = None
        if revision is not None:
            norm_revision = str(revision)
            if len(norm_revision) > 64:
                raise ToolError(json.dumps({"profile": PROFILE, "error": {"code": "INVALID_REQUEST", "message": "revision exceeds 64 characters"}}))
        req = {"mode": mode, "program_id": program_id, "revision": norm_revision, "arguments": arguments,
               "expected_contract_digest": expected_contract_digest, "idempotency_key": idempotency_key,
               "invocation_id": invocation_id, "capability_request": capability_request,
               "acting_role": acting_role, "role_key": role_key, "chat_session_ref": chat_session_ref}
        return await call(gateway.execute, a, {k: v for k, v in req.items() if v is not None})

    mcp.add_tool(search, name=TOOL_NAMES[0], description="TOOL CATALOG DISCOVERY ONLY: find registered Custodium programs and operations you are allowed to call. Does NOT search user data, books, or knowledge bases — to search a knowledge base or run any action, call custodium.execute.",
                 annotations=ToolAnnotations(readOnlyHint=True, idempotentHint=True, openWorldHint=False))
    mcp.add_tool(describe, name=TOOL_NAMES[1], description="Expand selected contract sections of one candidate (id), or of up to 16 candidates at one catalog revision (ids; hidden and unknown ids are both listed in missing). The 512 KiB limit of the ids form counts the canonical JSON of the result.",
                 annotations=ToolAnnotations(readOnlyHint=True, idempotentHint=True, openWorldHint=False))
    mcp.add_tool(execute, name=TOOL_NAMES[2],
                 description="Run a registered program (program_id + arguments) or a direct-call operation (capability_request; see custodium.describe execute_template), or check, resume or cancel an invocation.",
                 annotations=ToolAnnotations(readOnlyHint=False, idempotentHint=False, destructiveHint=True, openWorldHint=True))
    return mcp


PRM_PATHS: tuple[str, ...] = (
    "/.well-known/oauth-protected-resource",
    "/.well-known/oauth-protected-resource/mcp",
)


class BearerActor:
    """ASGI middleware: authenticate the bearer token through the AuthPort and bind the actor."""

    def __init__(
        self,
        app,
        auth: AuthPort,
        open_paths: tuple[str, ...] = ("/health",),
        www_authenticate: str = "Bearer",
    ) -> None:
        self.app = app
        self.auth = auth
        self.open_paths = open_paths
        self.www_authenticate = www_authenticate

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["path"] in self.open_paths:
            return await self.app(scope, receive, send)
        header = dict(scope.get("headers") or []).get(b"authorization", b"").decode("latin-1")
        actor = None
        if header[:7].lower() == "bearer ":
            actor = self.auth.authenticate(header[7:].strip())
        if actor is None:
            resp = JSONResponse(
                {"code": "UNAUTHENTICATED"},
                status_code=401,
                headers={"WWW-Authenticate": self.www_authenticate},
            )
            return await resp(scope, receive, send)
        token = _actor.set(actor)
        try:
            return await self.app(scope, receive, send)
        finally:
            _actor.reset(token)


def health_payload(gateway: Gateway) -> dict:
    return {"status": "ok", "service": "custodium", "version": __version__,
            "revision": os.environ.get("CUSTODIUM_REVISION", "unknown"), "profile": PROFILE,
            "tools": list(TOOL_NAMES), "catalog_revision": gateway.catalog.catalog_revision()}


def create_app(
    gateway: Gateway,
    auth: AuthPort,
    *,
    oauth_metadata: Mapping[str, Any] | None = None,
    www_authenticate: str | None = None,
) -> Starlette:
    mcp = build_mcp(gateway)
    mcp_app = mcp.streamable_http_app()

    if oauth_metadata is None:
        fn = getattr(auth, "protected_resource_metadata", None)
        if callable(fn):
            oauth_metadata = fn()
    if www_authenticate is None:
        fn = getattr(auth, "www_authenticate", None)
        www_authenticate = fn() if callable(fn) else "Bearer"

    async def health(request):
        return JSONResponse(health_payload(gateway))

    routes: list[Any] = [Route("/health", health, methods=["GET"])]
    open_paths: tuple[str, ...] = ("/health",)
    if oauth_metadata is not None:
        prm_payload = dict(oauth_metadata)

        async def prm(request):
            return JSONResponse(prm_payload)

        for prm_path in PRM_PATHS:
            routes.append(Route(prm_path, prm, methods=["GET"]))
        open_paths = ("/health",) + PRM_PATHS

    @contextlib.asynccontextmanager
    async def lifespan(app):
        async with mcp.session_manager.run():
            yield

    app = Starlette(routes=routes + list(mcp_app.routes), lifespan=lifespan)
    app.add_middleware(BearerActor, auth=auth, open_paths=open_paths, www_authenticate=www_authenticate)
    return app
