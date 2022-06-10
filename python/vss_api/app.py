"""FastAPI application exposing the ceremony ledger and VSS operations.

The service never stores secrets or share values. Split operations persist only
public metadata (group, threshold, total, commitments, digest); combine and
verify operations append a digest-only audit entry. A JSON error envelope with a
stable code is returned for every failure.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import time
import uuid
from typing import Any

from fastapi import APIRouter, FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from vss_core import __version__ as core_version
from vss_core.codec import canonical_json, serialize_split, sha256_hex
from vss_core.errors import (
    InvalidPayloadError,
    NotFoundError,
    VssError,
)
from vss_core.feldman import reconstruct_verified, validate_commitments, verify_shares
from vss_core.groups import list_groups
from vss_core.shamir import (
    combine_secret,
    resolve_group,
    split_secret,
)
from vss_core.types import Share

from .log import configure_logging
from .schemas import (
    AuditListOut,
    AuditVerifyOut,
    CeremonyListOut,
    CeremonyOut,
    CombineIn,
    CombineOut,
    GroupOut,
    GroupsOut,
    HealthOut,
    RegisterIn,
    SplitIn,
    SplitOut,
    VerificationItemOut,
    VerifyIn,
    VerifyOut,
)
from .settings import Settings
from .storage import CeremonyStore

REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _request_id(request: Request) -> str:
    return getattr(request.state, "request_id", "-")


def _error_payload(
    code: str, message: str, details: dict[str, Any] | None, request_id: str
) -> dict[str, Any]:
    return {
        "error": {
            "code": code,
            "message": message,
            "details": details or {},
            "requestId": request_id,
        }
    }


class BodySizeLimitMiddleware:
    """Reject request bodies above the configured limit with HTTP 413.

    The body is buffered (bounded by the limit) so that chunked uploads are
    measured too, then replayed to the application unchanged.
    """

    def __init__(self, app: Any, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            body.extend(chunk)
            if len(body) > self.max_bytes:
                request_id = "-"
                state = scope.get("state")
                if isinstance(state, dict):
                    request_id = str(state.get("request_id", "-"))
                response = JSONResponse(
                    status_code=413,
                    content=_error_payload(
                        "payload_too_large",
                        "request body exceeds the configured limit",
                        {"limit": self.max_bytes},
                        request_id,
                    ),
                )
                await response(scope, receive, send)
                return
            if not message.get("more_body", False):
                break
        replayed = False
        buffered = bytes(body)

        async def replay() -> dict[str, Any]:
            nonlocal replayed
            if replayed:
                return {"type": "http.disconnect"}
            replayed = True
            return {"type": "http.request", "body": buffered, "more_body": False}

        await self.app(scope, replay, send)


class RequestLogMiddleware:
    """Attach a request id and emit one structured log line per request."""

    def __init__(self, app: Any, logger: Any) -> None:
        self.app = app
        self.logger = logger

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {
            key.decode("latin-1").lower(): value.decode("latin-1")
            for key, value in scope.get("headers", [])
        }
        provided = headers.get("x-request-id", "")
        request_id = provided if REQUEST_ID_PATTERN.match(provided) else uuid.uuid4().hex
        state = scope.setdefault("state", {})
        state["request_id"] = request_id
        started = time.perf_counter()
        status_holder = {"status": 500}

        async def send_wrapper(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                status_holder["status"] = message["status"]
                message.setdefault("headers", []).append(
                    (b"x-request-id", request_id.encode("ascii"))
                )
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            duration = (time.perf_counter() - started) * 1000.0
            self.logger.info(
                "request",
                extra={
                    "requestId": request_id,
                    "method": scope.get("method"),
                    "path": scope.get("path"),
                    "status": status_holder["status"],
                    "durationMs": round(duration, 3),
                },
            )


def _get_store(request: Request) -> CeremonyStore:
    return request.app.state.store


def _get_settings(request: Request) -> Settings:
    return request.app.state.settings


def _decode_secret(raw: str) -> bytes:
    try:
        return base64.b64decode(raw.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise InvalidPayloadError(
            "secret must be valid base64", details={"length": len(raw)}
        ) from exc


def _parse_commitments(
    values: list[str], group_name: str, threshold: int | None = None
) -> tuple[int, ...]:
    group = resolve_group(group_name)
    try:
        commitments = tuple(int(value, 10) for value in values)
    except ValueError as exc:
        raise InvalidPayloadError("commitment is not a valid integer") from exc
    return validate_commitments(commitments, group, threshold=threshold)


def _operation_digest(body: dict[str, Any]) -> str:
    return sha256_hex(canonical_json(body).encode("utf-8"))


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the FastAPI application with routes, middleware and error handlers."""
    resolved = settings or Settings.from_env()
    logger = configure_logging(resolved.log_level)
    store = CeremonyStore(resolved.database_path)

    app = FastAPI(
        title="Verifiable Secret Sharing Ceremony Ledger",
        version=core_version,
        description=(
            "Threshold secret sharing and Feldman VSS with a public, hash-chained "
            "ceremony ledger. Secrets and shares are never persisted."
        ),
    )
    app.state.settings = resolved
    app.state.store = store

    app.add_middleware(BodySizeLimitMiddleware, max_bytes=resolved.max_request_bytes)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(resolved.cors_origins) if resolved.cors_origins else [],
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "X-Request-ID"],
        expose_headers=["X-Request-ID"],
        max_age=600,
    )
    app.add_middleware(RequestLogMiddleware, logger=logger)

    @app.exception_handler(VssError)
    async def handle_vss_error(request: Request, exc: VssError) -> JSONResponse:
        logger.warning(
            "request_failed",
            extra={"requestId": _request_id(request), "errorCode": exc.code},
        )
        return JSONResponse(
            status_code=exc.http_status,
            content=_error_payload(exc.code, exc.message, exc.details, _request_id(request)),
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        details = [
            {
                "field": ".".join(str(part) for part in error.get("loc", ()) if part != "body"),
                "message": error.get("msg", "invalid value"),
            }
            for error in exc.errors()
        ]
        return JSONResponse(
            status_code=422,
            content=_error_payload(
                "validation_error",
                "request validation failed",
                {"errors": details},
                _request_id(request),
            ),
        )

    @app.exception_handler(NotFoundError)
    async def handle_not_found(request: Request, exc: NotFoundError) -> JSONResponse:
        return JSONResponse(
            status_code=404,
            content=_error_payload(exc.code, exc.message, exc.details, _request_id(request)),
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = "not_found" if exc.status_code == 404 else "http_error"
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_payload(code, str(exc.detail), None, _request_id(request)),
        )

    @app.exception_handler(Exception)
    async def handle_unexpected(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("unhandled_error", extra={"requestId": _request_id(request)})
        return JSONResponse(
            status_code=500,
            content=_error_payload(
                "internal_error", "internal server error", None, _request_id(request)
            ),
        )

    api = APIRouter(prefix="/api")

    @app.get("/healthz", response_model=HealthOut, tags=["ops"])
    def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "vss-ceremony-ledger",
            "version": core_version,
            "groups": [group.name for group in list_groups()],
            "database": "sqlite",
        }

    @api.get("/groups", response_model=GroupsOut, tags=["metadata"])
    def groups() -> dict[str, Any]:
        return {"groups": [GroupOut(**group.to_dict()) for group in list_groups()]}

    @api.post("/split", response_model=SplitOut, status_code=201, tags=["ceremony"])
    def split(request: Request, body: SplitIn) -> dict[str, Any]:
        settings_ = _get_settings(request)
        group = resolve_group(body.group or settings_.default_group)
        secret = _decode_secret(body.secret)
        coefficients = (
            None if body.coefficients is None else [int(value, 10) for value in body.coefficients]
        )
        result = split_secret(
            secret,
            body.threshold,
            body.total,
            group,
            coefficients=coefficients,
        )
        wire = serialize_split(result)
        payload = json.loads(wire)
        record = _get_store(request).create_ceremony(
            group_name=group.name,
            threshold=result.threshold,
            total=result.total,
            secret_length=result.secret_length,
            commitments=result.commitments,
        )
        logger.info(
            "ceremony_created",
            extra={
                "requestId": _request_id(request),
                "ceremonyId": record["id"],
                "groupId": group.name,
                "threshold": result.threshold,
                "total": result.total,
            },
        )
        return {"ceremony": record, "payload": payload, "payloadJson": wire}

    @api.post("/combine", response_model=CombineOut, tags=["ceremony"])
    def combine(request: Request, body: CombineIn) -> dict[str, Any]:
        settings_ = _get_settings(request)
        group = resolve_group(body.group or settings_.default_group)
        shares = tuple(Share(index=item.index, value=int(item.value, 10)) for item in body.shares)
        verified = body.commitments is not None
        threshold: int | None = None
        if body.commitments is not None:
            commitments = _parse_commitments(body.commitments, group.name)
            threshold = len(commitments)
            secret = reconstruct_verified(
                shares,
                commitments,
                group,
                threshold=threshold,
                expected_length=body.expectedLength,
            )
        else:
            secret = combine_secret(shares, group, expected_length=body.expectedLength)
        digest = _operation_digest(
            {
                "action": "combine",
                "group": group.name,
                "shareCount": len(shares),
                "verified": verified,
                "secretLength": len(secret),
            }
        )
        audit = _get_store(request).record_operation("combine", digest)
        logger.info(
            "secret_combined",
            extra={
                "requestId": _request_id(request),
                "groupId": group.name,
                "ceremonyId": None,
                "threshold": threshold,
            },
        )
        return {
            "secret": base64.b64encode(secret).decode("ascii"),
            "secretLength": len(secret),
            "verified": verified,
            "threshold": threshold,
            "group": group.name,
            "sharesUsed": len(shares),
            "auditSeq": audit["seq"],
        }

    @api.post("/verify", response_model=VerifyOut, tags=["ceremony"])
    def verify(request: Request, body: VerifyIn) -> dict[str, Any]:
        settings_ = _get_settings(request)
        group = resolve_group(body.group or settings_.default_group)
        shares = tuple(Share(index=item.index, value=int(item.value, 10)) for item in body.shares)
        threshold = body.threshold if body.threshold is not None else len(body.commitments)
        commitments = _parse_commitments(body.commitments, group.name, threshold=threshold)
        results = verify_shares(shares, commitments, group, threshold=threshold)
        faulty = sorted(result.index for result in results if not result.ok)
        digest = _operation_digest(
            {
                "action": "verify",
                "group": group.name,
                "shareCount": len(shares),
                "faultyIndices": faulty,
            }
        )
        audit = _get_store(request).record_operation("verify", digest)
        return {
            "results": [VerificationItemOut(**result.to_dict()) for result in results],
            "allValid": not faulty,
            "faultyIndices": faulty,
            "threshold": threshold,
            "group": group.name,
            "auditSeq": audit["seq"],
        }

    @api.post("/ceremonies", response_model=CeremonyOut, status_code=201, tags=["ledger"])
    def register(request: Request, body: RegisterIn) -> dict[str, Any]:
        settings_ = _get_settings(request)
        group = resolve_group(body.group or settings_.default_group)
        if body.secretLength > group.max_secret_bytes:
            raise InvalidPayloadError(
                "secretLength exceeds the group capacity",
                details={"secretLength": body.secretLength, "maximum": group.max_secret_bytes},
            )
        commitments = _parse_commitments(body.commitments, group.name, threshold=body.threshold)
        record = _get_store(request).create_ceremony(
            group_name=group.name,
            threshold=body.threshold,
            total=body.total,
            secret_length=body.secretLength,
            commitments=commitments,
            action="register",
        )
        return record

    @api.get("/ceremonies", response_model=CeremonyListOut, tags=["ledger"])
    def list_ceremonies(
        request: Request,
        limit: int = Query(default=20, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=1_000_000),
    ) -> dict[str, Any]:
        items, total = _get_store(request).list_ceremonies(limit=limit, offset=offset)
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    @api.get("/ceremonies/{ceremony_id}", response_model=CeremonyOut, tags=["ledger"])
    def get_ceremony(request: Request, ceremony_id: str) -> dict[str, Any]:
        return _get_store(request).get_ceremony(ceremony_id)

    @api.get("/audit", response_model=AuditListOut, tags=["ledger"])
    def list_audit(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0, le=1_000_000),
    ) -> dict[str, Any]:
        items, total = _get_store(request).list_audit(limit=limit, offset=offset)
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    @api.get("/audit/verify", response_model=AuditVerifyOut, tags=["ledger"])
    def verify_audit(request: Request) -> dict[str, Any]:
        return _get_store(request).verify_audit_chain()

    app.include_router(api)

    logger.info(
        "service_configured",
        extra={"groupId": resolved.default_group, "path": str(resolved.database_path)},
    )
    return app
