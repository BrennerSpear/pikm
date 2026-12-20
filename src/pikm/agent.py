"""Loopback-only absolute pointer service."""

import hashlib
import hmac
import os
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Literal

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .hid import (
    DEFAULT_INHIBIT_PATH,
    DEFAULT_MAC_STATE_PATH,
    HIDError,
    PointerHID,
    is_inhibited,
    write_mac_state,
)


class Click(BaseModel):
    x: float = Field(ge=0.0, le=1.0, allow_inf_nan=False)
    y: float = Field(ge=0.0, le=1.0, allow_inf_nan=False)
    button: Literal["left", "right"] = "left"
    double: bool = False


class MacState(BaseModel):
    state: Literal["locked", "unlocked"]


class TokenBucket:
    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self.clock = clock
        self.updated = clock()
        self.tokens = 8.0

    def take(self, count: int) -> bool:
        now = self.clock()
        self.tokens = min(8.0, self.tokens + (now - self.updated) * 4.0)
        self.updated = now
        if self.tokens < count:
            return False
        self.tokens -= count
        return True


def _authorized(header: str, path: Path) -> bool:
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token or any(c.isspace() for c in token):
        return False
    try:
        expected = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        return False
    return hmac.compare_digest(hashlib.sha256(token.encode()).hexdigest(), expected)


def create_agent_app(
    pointer: PointerHID | None = None,
    token_hash_path: Path | None = None,
    inhibit_path: Path | None = None,
    mac_state_path: Path | None = None,
    *,
    clock: Callable[[], float] = time.monotonic,
) -> FastAPI:
    pointer = pointer or PointerHID()
    token_hash_path = token_hash_path or Path(
        os.getenv("PIKM_AGENT_TOKEN_HASH_FILE", "/etc/pikm/agent-token.sha256")
    )
    inhibit_path = inhibit_path or Path(
        os.getenv("PIKM_INHIBIT_PATH", str(DEFAULT_INHIBIT_PATH))
    )
    mac_state_path = mac_state_path or Path(
        os.getenv("PIKM_MAC_STATE_PATH", str(DEFAULT_MAC_STATE_PATH))
    )
    bucket = TokenBucket(clock)
    lock = threading.Lock()
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if "origin" in request.headers:
            response = JSONResponse({"detail": "browser origins are not allowed"}, 403)
        else:
            response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(Exception)
    async def internal_error(request: Request, exc: Exception):
        return JSONResponse(
            {"detail": "internal server error"},
            500,
            headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"},
        )

    @app.exception_handler(RequestValidationError)
    async def invalid_body(request: Request, exc: RequestValidationError):
        return JSONResponse({"detail": "invalid request body"}, 422)

    @app.get("/health")
    def health():
        return {"hid_ready": pointer.is_ready()}

    def authenticate(request: Request):
        if not _authorized(request.headers.get("authorization", ""), token_hash_path):
            raise HTTPException(401, "unauthorized")

    @app.post("/click", dependencies=[Depends(authenticate)])
    def click(body: Click):
        with lock:
            if is_inhibited(inhibit_path):
                raise HTTPException(423, "unlock in progress")
            if not bucket.take(2 if body.double else 1):
                raise HTTPException(429, "rate limit exceeded")
            try:
                pointer.click(body.x, body.y, button=body.button, double=body.double)
            except HIDError:
                raise HTTPException(503, "pointer unavailable") from None
        return {"ok": True}

    @app.post("/state", dependencies=[Depends(authenticate)])
    def report_state(body: MacState):
        try:
            write_mac_state(mac_state_path, body.state)
        except OSError:
            raise HTTPException(503, "state storage unavailable") from None
        return {"ok": True}

    return app


def main() -> None:
    uvicorn.run(create_agent_app(), host="127.0.0.1", port=8788, access_log=False)
