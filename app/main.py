"""Guardian Integration Gateway - secure middleware service.

Flow for ``POST /secure-inquiry``:

    1. Validate the JSON contract (size, charset, length).
    2. Redact emails / credit cards / SSNs with the AI-generated sanitizer.
    3. Call the mock upstream AI through a circuit breaker (2s simulated call).
    4. Append an audit record: encrypted original + plaintext redacted message.

The breaker opens after N consecutive upstream failures and then fails fast
with "Service Busy" without waiting for the upstream timeout.
"""

from __future__ import annotations

import logging
import math
import secrets
import time
import uuid
from typing import Any, Dict, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import __version__
from .ai_client import MockAIClient, MockAIError
from .audit import AuditIntegrityError, AuditStore
from .circuit_breaker import CircuitBreaker, CircuitOpenError
from .config import Settings
from .crypto import AuditCipher
from .logging_config import configure_logging
from .models import InquiryRequest, InquiryResponse, MockAIConfigRequest
from .sanitizer import Sanitizer
from .security import SlidingWindowRateLimiter

logger = logging.getLogger("guardian")

FALLBACK_MESSAGE = "Service Busy"
_SAFE_PROBE_PATHS = ("/secure-inquiry", "/admin", "/health")


# ---------------------------------------------------------------------------
# dependencies
# ---------------------------------------------------------------------------
async def require_admin(
    request: Request,
    x_admin_token: Optional[str] = Header(default=None, alias="X-Admin-Token"),
) -> None:
    expected = request.app.state.settings.admin_token
    provided = x_admin_token or ""
    # Constant-time comparison to avoid token oracle attacks.
    if not secrets.compare_digest(provided, expected):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing admin token",
            headers={"WWW-Authenticate": "X-Admin-Token"},
        )


# ---------------------------------------------------------------------------
# app factory
# ---------------------------------------------------------------------------
def create_app(settings: Optional[Settings] = None) -> FastAPI:
    settings = settings or Settings()
    settings.validate_for_startup()
    configure_logging(settings.log_level)

    if settings.admin_token == "dev-admin-token-change-me":
        logger.warning(
            "Using the default ADMIN_TOKEN. Change it before exposing this service."
        )

    cipher = AuditCipher(settings.audit_encryption_key, settings.audit_key_path)
    audit_store = AuditStore(settings.audit_log_path, cipher)
    sanitizer = Sanitizer(max_length=settings.max_message_length)
    breaker = CircuitBreaker(
        failure_threshold=settings.circuit_failure_threshold,
        recovery_timeout_seconds=settings.circuit_recovery_timeout_seconds,
    )
    ai_client = MockAIClient(
        delay_seconds=settings.mock_ai_delay_seconds,
        failure_mode=settings.mock_ai_failure_mode,
    )
    rate_limiter = SlidingWindowRateLimiter(settings.rate_limit_per_minute)

    app = FastAPI(
        title=settings.app_name,
        version=__version__,
        description=(
            "Secure middleware that redacts PII before an AI call, audits every "
            "request with encryption-at-rest, and protects the upstream with a "
            "circuit breaker."
        ),
        docs_url=None if settings.is_production else "/docs",
        redoc_url=None,
        openapi_url=None if settings.is_production else "/openapi.json",
    )

    app.state.settings = settings
    app.state.cipher = cipher
    app.state.audit_store = audit_store
    app.state.sanitizer = sanitizer
    app.state.breaker = breaker
    app.state.ai_client = ai_client
    app.state.rate_limiter = rate_limiter

    # -- middleware ---------------------------------------------------------
    @app.middleware("http")
    async def request_guard(request: Request, call_next):
        request_id = uuid.uuid4().hex
        request.state.request_id = request_id
        client_ip = request.client.host if request.client else "unknown"
        started = time.perf_counter()

        def finalize(response):
            response.headers["X-Request-ID"] = request_id
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Referrer-Policy"] = "no-referrer"
            response.headers["Cache-Control"] = "no-store"
            response.headers["Permissions-Policy"] = (
                "camera=(), microphone=(), geolocation=()"
            )
            if request.url.path.startswith(_SAFE_PROBE_PATHS):
                response.headers["Content-Security-Policy"] = (
                    "default-src 'none'; frame-ancestors 'none'"
                )
            if settings.is_production:
                response.headers["Strict-Transport-Security"] = (
                    "max-age=63072000; includeSubDomains"
                )
            return response

        def error(status_code: int, detail: str, extra_headers=None):
            body = {
                "requestId": request_id,
                "status": "error",
                "detail": detail,
            }
            headers = dict(extra_headers or {})
            return finalize(JSONResponse(status_code=status_code, content=body, headers=headers))

        # Body-size guard (Content-Length). Chunked uploads are rejected so a
        # caller cannot bypass the limit by omitting the header.
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                too_large = int(content_length) > settings.max_body_bytes
            except ValueError:
                return error(400, "Invalid Content-Length header")
            if too_large:
                return error(413, "Request body too large")
        elif request.method in {"POST", "PUT", "PATCH"} and "chunked" in request.headers.get(
            "transfer-encoding", ""
        ).lower():
            return error(411, "Content-Length required")

        if not await rate_limiter.allow(client_ip):
            return error(429, "Rate limit exceeded", {"Retry-After": "60"})

        try:
            response = await call_next(request)
        except Exception:  # noqa: BLE001 - last-resort guard, never leak details
            logger.exception("unhandled_exception request_id=%s", request_id)
            return error(500, "Internal server error")

        duration_ms = round((time.perf_counter() - started) * 1000, 2)
        finalize(response)
        logger.info(
            "request_complete",
            extra={
                "event": "http_request",
                "request_id": request_id,
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code,
                "duration_ms": duration_ms,
                "client_ip": client_ip,
            },
        )
        return response

    # -- error handlers -----------------------------------------------------
    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(request: Request, exc: RequestValidationError):
        # Only location/type/message are echoed; the raw input is never
        # returned, so invalid PII cannot bounce back in an error response.
        safe_errors = [
            {
                "loc": [str(part) for part in error.get("loc", [])],
                "msg": error.get("msg", "invalid value"),
                "type": error.get("type", "value_error"),
            }
            for error in exc.errors()
        ]
        return JSONResponse(
            status_code=422,
            content={
                "requestId": getattr(request.state, "request_id", None),
                "status": "error",
                "detail": "Invalid request payload",
                "errors": safe_errors,
            },
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_error_handler(request: Request, exc: StarletteHTTPException):
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "requestId": getattr(request.state, "request_id", None),
                "status": "error",
                "detail": exc.detail,
            },
            headers=exc.headers,
        )

    # -- public endpoints ---------------------------------------------------
    @app.get("/", tags=["meta"])
    async def root() -> Dict[str, Any]:
        return {
            "service": settings.app_name,
            "version": __version__,
            "docs": None if settings.is_production else "/docs",
            "endpoints": ["POST /secure-inquiry", "GET /health", "GET /admin/state"],
        }

    @app.get("/health", tags=["meta"])
    async def health(request: Request) -> Dict[str, Any]:
        snapshot = await request.app.state.breaker.snapshot()
        return {
            "status": "ok",
            "service": settings.app_name,
            "version": __version__,
            "circuit": snapshot["state"],
        }

    @app.post(
        "/secure-inquiry",
        response_model=InquiryResponse,
        responses={502: {"description": "Upstream AI failure"}, 503: {"description": "Circuit open"}},
        tags=["gateway"],
    )
    async def secure_inquiry(payload: InquiryRequest, request: Request):
        request_id: str = request.state.request_id
        started = time.perf_counter()

        # Step 1 - sanitise before anything leaves the process or hits disk.
        sanitized = request.app.state.sanitizer.sanitize(payload.message)

        # Step 2 - call the upstream through the circuit breaker.
        status = "ok"
        http_status = 200
        answer = ""
        detail: Optional[str] = None
        retry_after: Optional[float] = None

        try:
            answer = await request.app.state.breaker.call(
                lambda: request.app.state.ai_client.generate(sanitized.text)
            )
        except CircuitOpenError as exc:
            # Instant path: no 2s wait, no upstream call.
            status = "fallback"
            http_status = 503
            answer = FALLBACK_MESSAGE
            detail = "Circuit breaker is open; upstream temporarily isolated"
            retry_after = exc.retry_after_seconds
            logger.warning(
                "circuit_open request_id=%s retry_in=%s", request_id, retry_after
            )
        except MockAIError:
            # The failing request that trips the breaker still pays the latency.
            status = "upstream_error"
            http_status = 502
            answer = FALLBACK_MESSAGE
            detail = "Upstream AI unavailable"
            logger.warning("upstream_failure request_id=%s", request_id)

        latency_ms = int(round((time.perf_counter() - started) * 1000))
        circuit_snapshot = await request.app.state.breaker.snapshot()
        circuit_state = str(circuit_snapshot["state"])

        # Step 3 - audit trail (fail closed if the audit DB is unavailable).
        try:
            await request.app.state.audit_store.record(
                request_id=request_id,
                user_id=payload.userId,
                original_message=payload.message,
                redacted_message=sanitized.text,
                redactions=sanitized.counts,
                status=status,
                http_status=http_status,
                answer=answer,
                latency_ms=latency_ms,
                circuit_state=circuit_state,
            )
        except (OSError, AuditIntegrityError, RuntimeError):
            logger.exception("audit_write_failed request_id=%s", request_id)
            raise HTTPException(
                status_code=500, detail="Audit log unavailable"
            ) from None

        body: Dict[str, Any] = {
            "requestId": request_id,
            "userId": payload.userId,
            "sanitizedMessage": sanitized.text,
            "redactions": sanitized.counts,
            "answer": answer,
            "status": status,
            "latencyMs": latency_ms,
            "circuitState": circuit_state,
        }
        if detail:
            body["detail"] = detail

        response = JSONResponse(status_code=http_status, content=body)
        if retry_after is not None:
            response.headers["Retry-After"] = str(max(1, math.ceil(retry_after)))
        return response

    # -- admin endpoints (token protected) ----------------------------------
    @app.get("/admin/state", tags=["admin"], dependencies=[Depends(require_admin)])
    async def admin_state(request: Request) -> Dict[str, Any]:
        breaker_snapshot = await request.app.state.breaker.snapshot()
        ai_snapshot = await request.app.state.ai_client.snapshot()
        return {
            "environment": settings.app_env,
            "circuitBreaker": breaker_snapshot,
            "mockAI": ai_snapshot,
            "failureInjectionEnabled": settings.allow_mock_failure_injection,
            "audit": {
                "path": str(settings.audit_log_path),
                "encryption": "Fernet (AES-128-CBC + HMAC-SHA256)",
                "tamperEvidentChain": True,
            },
            "sanitizer": {
                "redactionMarkers": [
                    "<REDACTED: EMAIL>",
                    "<REDACTED: CREDIT_CARD>",
                    "<REDACTED: SSN>",
                ],
                "detects": ["emails", "13-19 digit cards", "9-digit SSNs"],
            },
        }

    @app.post(
        "/admin/mock-ai",
        tags=["admin"],
        dependencies=[Depends(require_admin)],
    )
    async def configure_mock_ai(payload: MockAIConfigRequest, request: Request):
        if not settings.allow_mock_failure_injection:
            raise HTTPException(
                status_code=403, detail="Failure injection is disabled in this environment"
            )
        await request.app.state.ai_client.configure(
            mode=payload.mode, next_failures=payload.nextNFailures
        )
        return {
            "status": "ok",
            "mockAI": await request.app.state.ai_client.snapshot(),
        }

    @app.post(
        "/admin/circuit-breaker/reset",
        tags=["admin"],
        dependencies=[Depends(require_admin)],
    )
    async def reset_circuit(request: Request):
        await request.app.state.breaker.reset()
        logger.warning("circuit_manual_reset")
        return {
            "status": "ok",
            "circuitBreaker": await request.app.state.breaker.snapshot(),
        }

    @app.get("/admin/audit", tags=["admin"], dependencies=[Depends(require_admin)])
    async def list_audit(
        request: Request,
        limit: int = Query(default=20, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
        decrypt: bool = Query(default=False),
    ):
        try:
            return await request.app.state.audit_store.list_entries(
                limit=limit, offset=offset, include_original=decrypt
            )
        except AuditIntegrityError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from None

    @app.get(
        "/admin/audit/verify", tags=["admin"], dependencies=[Depends(require_admin)]
    )
    async def verify_audit(request: Request):
        try:
            return await request.app.state.audit_store.verify_chain()
        except AuditIntegrityError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from None

    return app
