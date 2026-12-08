"""OBS-01 private authenticated HTTP ingest boundary (C136/C285).

Exposes a minimal Starlette ASGI application that keeps PostgreSQL ingestor credentials
server-side while accepting authenticated OBS-01 export batches over HTTP:
- GET /health -> 200 {"ok": True, "service": "custodium-obs-ingest"}
- POST /v1/obs/exports -> bearer-authenticated, body-size-bounded ingest delegating to
  PostgresCentralIngestStore(ingestor_dsn).ingest(payload, bearer_token=token).
"""
from __future__ import annotations

import asyncio
import json
import time

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from .obs_central_pg import (
    DEFAULT_LOCK_TIMEOUT_MS,
    DEFAULT_STATEMENT_TIMEOUT_MS,
    IngestTimeoutError,
    PostgresCentralIngestStore,
    ProducerAuthError,
)
from .obs_export import IngestConflictError

DEFAULT_MAX_BODY_BYTES = 4 * 1024 * 1024
DEFAULT_MAX_ROWS = 5000
DEFAULT_REQUEST_TIMEOUT_S = 10.0
DEFAULT_MAX_CONCURRENT_INGESTS = 8
SERVICE_NAME = "custodium-obs-ingest"


class _PayloadTooLargeError(Exception):
    """Raised internally when a request body exceeds max_body_bytes."""


def _extract_bearer_token(auth_header: str | None) -> str | None:
    if not auth_header:
        return None
    scheme, sep, rest = auth_header.strip().partition(" ")
    if not sep or scheme.lower() != "bearer":
        return None
    token = rest.strip()
    if not token or any(ch.isspace() for ch in token):
        return None
    return token


def _is_unauthenticated_error(exc: ProducerAuthError) -> bool:
    msg = str(exc)
    return msg == "missing bearer_token" or msg == "unknown producer token"


async def _read_bounded_body(request: Request, max_body_bytes: int) -> bytes:
    raw_cl = request.headers.get("content-length")
    if raw_cl is not None:
        try:
            content_length = int(raw_cl.strip())
        except ValueError:
            raise ValueError("invalid Content-Length header") from None
        if content_length < 0:
            raise ValueError("negative Content-Length header")
        if content_length > max_body_bytes:
            raise _PayloadTooLargeError()

    buf = bytearray()
    async for chunk in request.stream():
        if not chunk:
            continue
        if len(buf) + len(chunk) > max_body_bytes:
            raise _PayloadTooLargeError()
        buf.extend(chunk)
    return bytes(buf)


def create_obs_ingest_app(
    ingestor_dsn: str,
    *,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    max_rows: int = DEFAULT_MAX_ROWS,
    request_timeout_s: float = DEFAULT_REQUEST_TIMEOUT_S,
    statement_timeout_ms: int = DEFAULT_STATEMENT_TIMEOUT_MS,
    lock_timeout_ms: int = DEFAULT_LOCK_TIMEOUT_MS,
    max_concurrent_ingests: int = DEFAULT_MAX_CONCURRENT_INGESTS,
) -> Starlette:
    """Create the private authenticated Starlette ASGI app for OBS-01 central ingest."""
    if type(ingestor_dsn) is not str or not ingestor_dsn:
        raise ValueError("ingestor_dsn must be a non-empty string")
    if type(max_body_bytes) is not int or max_body_bytes <= 0:
        raise ValueError("max_body_bytes must be a positive integer")
    if type(max_rows) is not int or max_rows <= 0:
        raise ValueError("max_rows must be a positive integer")
    if isinstance(request_timeout_s, bool) or not isinstance(request_timeout_s, (int, float)) or request_timeout_s <= 0:
        raise ValueError("request_timeout_s must be a positive number")
    if type(statement_timeout_ms) is not int or statement_timeout_ms <= 0:
        raise ValueError("statement_timeout_ms must be a positive integer")
    if type(lock_timeout_ms) is not int or lock_timeout_ms <= 0:
        raise ValueError("lock_timeout_ms must be a positive integer")
    if type(max_concurrent_ingests) is not int or max_concurrent_ingests <= 0:
        raise ValueError("max_concurrent_ingests must be a positive integer")

    store = PostgresCentralIngestStore(
        ingestor_dsn,
        statement_timeout_ms=statement_timeout_ms,
        lock_timeout_ms=lock_timeout_ms,
    )
    ingest_semaphore = asyncio.Semaphore(max_concurrent_ingests)

    async def health(request: Request) -> JSONResponse:
        return JSONResponse({"ok": True, "service": SERVICE_NAME}, status_code=200)

    async def ingest_export(request: Request) -> JSONResponse:
        token = _extract_bearer_token(request.headers.get("authorization"))
        if token is None:
            return JSONResponse(
                {"error": "unauthorized"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )

        deadline = time.monotonic() + float(request_timeout_s)
        try:
            raw_body = await asyncio.wait_for(
                _read_bounded_body(request, max_body_bytes),
                timeout=max(0.001, deadline - time.monotonic()),
            )
        except asyncio.TimeoutError:
            return JSONResponse({"error": "request_timeout"}, status_code=408)
        except _PayloadTooLargeError:
            return JSONResponse({"error": "payload_too_large"}, status_code=413)
        except ValueError:
            return JSONResponse({"error": "invalid_json"}, status_code=400)

        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            return JSONResponse({"error": "invalid_json"}, status_code=400)
        if not isinstance(payload, dict):
            return JSONResponse({"error": "invalid_json"}, status_code=400)

        facts = payload.get("facts")
        count = payload.get("count")
        totals = payload.get("totals")
        totals_rows = totals.get("rows") if isinstance(totals, dict) else None
        if (
            (isinstance(facts, list) and len(facts) > max_rows)
            or (type(count) is int and count > max_rows)
            or (type(totals_rows) is int and totals_rows > max_rows)
        ):
            return JSONResponse({"error": "too_many_rows", "max_rows": max_rows}, status_code=413)

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return JSONResponse({"error": "request_timeout", "outcome": "unknown"}, status_code=504)

        try:
            await asyncio.wait_for(ingest_semaphore.acquire(), timeout=remaining)
        except asyncio.TimeoutError:
            return JSONResponse({"error": "request_timeout", "outcome": "unknown"}, status_code=504)

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            ingest_semaphore.release()
            return JSONResponse({"error": "request_timeout", "outcome": "unknown"}, status_code=504)

        ingest_task = asyncio.create_task(
            asyncio.to_thread(store.ingest, payload, bearer_token=token)
        )

        def _release_on_done(fut: asyncio.Future) -> None:
            try:
                if not fut.cancelled():
                    fut.exception()
            finally:
                ingest_semaphore.release()

        ingest_task.add_done_callback(_release_on_done)

        try:
            ack = await asyncio.wait_for(asyncio.shield(ingest_task), timeout=remaining)
        except (asyncio.TimeoutError, IngestTimeoutError):
            return JSONResponse({"error": "request_timeout", "outcome": "unknown"}, status_code=504)
        except ProducerAuthError as exc:
            if _is_unauthenticated_error(exc):
                return JSONResponse(
                    {"error": "unauthorized", "detail": str(exc)},
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer"},
                )
            return JSONResponse({"error": "forbidden", "detail": str(exc)}, status_code=403)
        except IngestConflictError as exc:
            return JSONResponse({"error": "conflict", "detail": str(exc)}, status_code=409)

        return JSONResponse(ack, status_code=200)

    return Starlette(
        routes=[
            Route("/health", health, methods=["GET"]),
            Route("/v1/obs/exports", ingest_export, methods=["POST"]),
        ]
    )
