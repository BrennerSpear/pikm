"""Loopback web service: passkey-gated unlock and special keys over USB HID."""

import logging
import os
import threading
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from .hid import (
    DEFAULT_INHIBIT_PATH,
    DEFAULT_MAC_STATE_PATH,
    HIDError,
    KeyboardHID,
    clear_inhibit,
    read_mac_state,
    set_inhibit,
)
from .passkey import PasskeyAuth
from .vault import BootstrapTokenError, Vault, VaultError, b64u_decode

log = logging.getLogger("pikm.web")

STATIC_DIR = Path(__file__).parent / "static"
HOST, PORT = "127.0.0.1", 8787  # loopback only; a reverse proxy adds HTTPS
UNLOCK, LOCK = "unlock", "lock"
ACTIONS = frozenset({UNLOCK, LOCK})  # what a passkey may sign
INHIBIT_SECONDS = 5.0
SETTLE_SECONDS = 0.15  # lets an in-flight pointer click finish before typing starts

Credential = dict[str, Any]


class EnrollOptionsBody(BaseModel):
    bootstrap_token: str = Field(max_length=128)


class EncryptedSecret(BaseModel):
    ciphertext: str = Field(max_length=2048)
    iv: str = Field(max_length=32)


class EnrollBody(EnrollOptionsBody):
    credential: Credential
    encrypted_secret: EncryptedSecret


class AssertOptionsBody(BaseModel):
    action: str = Field(max_length=32)
    allow_unknown: bool = Field(default=False, strict=True)


class UnlockBody(BaseModel):
    credential: Credential
    key_b64: str = Field(max_length=64)
    allow_unknown: bool = Field(default=False, strict=True)


class LockBody(BaseModel):
    credential: Credential


def create_web_app(
    data_dir: Path | None = None,
    keyboard: KeyboardHID | None = None,
    origin: str | None = None,
    inhibit_path: Path | None = None,
    mac_state_path: Path | None = None,
) -> FastAPI:
    """Build the app. Unset arguments fall back to ``PIKM_*`` environment variables."""
    vault = Vault(data_dir)
    auth = PasskeyAuth(vault, origin)
    if keyboard is None:
        dry_run = os.getenv("PIKM_DRY_RUN", "").strip().lower() in {"1", "true", "yes", "on"}
        keyboard = KeyboardHID(dry_run=dry_run)
    inhibit_path = inhibit_path or Path(
        os.getenv("PIKM_INHIBIT_PATH", str(DEFAULT_INHIBIT_PATH))
    )
    mac_state_path = mac_state_path or Path(
        os.getenv("PIKM_MAC_STATE_PATH", str(DEFAULT_MAC_STATE_PATH))
    )
    hid_lock = threading.Lock()  # one HID action at a time

    app = FastAPI(title="pikm", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.vault = vault
    app.state.auth = auth

    @app.middleware("http")
    async def security(request: Request, call_next):
        # Browsers send Origin on every POST, so an exact match blocks CSRF and DNS rebinding.
        if request.method == "POST" and request.headers.get("origin") != auth.origin:
            response = JSONResponse({"detail": "invalid origin"}, status_code=403)
        else:
            response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(RequestValidationError)
    async def on_validation_error(_: Request, exc: RequestValidationError):
        # The default 422 echoes the offending input: a bootstrap token or vault key.
        return JSONResponse({"detail": "invalid request body"}, status_code=422)

    @app.exception_handler(VaultError)
    async def on_vault_error(_: Request, exc: VaultError):
        log.error("vault error: %s", exc)
        return JSONResponse({"detail": "vault error"}, status_code=500)

    @app.exception_handler(HIDError)
    async def on_hid_error(_: Request, exc: HIDError):
        log.error("HID error (%s)", type(exc).__name__)  # never the message: it may hold text
        return JSONResponse({"detail": "USB HID device error"}, status_code=503)

    @app.exception_handler(Exception)
    async def on_unexpected_error(_: Request, exc: Exception):
        log.error("unexpected error (%s)", type(exc).__name__)
        return JSONResponse(
            {"detail": "internal server error"},
            status_code=500,
            headers={
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Cache-Control": "no-store",
            },
        )

    def require_bootstrap(token: str) -> None:
        if not vault.verify_bootstrap_token(token):
            raise HTTPException(401, "invalid or already used bootstrap token")

    # Handlers are plain ``def`` so FastAPI runs them in its thread pool: HID writes block.

    @app.get("/")
    def index():
        return FileResponse(
            STATIC_DIR / "index.html", media_type="text/html", headers={"Cache-Control": "no-cache"}
        )

    @app.get("/api/status")
    def status() -> dict[str, Any]:
        return {
            "configured": vault.configured,
            "passkey_count": vault.passkey_count,
            "hid_ready": keyboard.is_ready(),
            "has_bootstrap_token": vault.has_bootstrap_token,
            "mac_state": read_mac_state(mac_state_path),
            "rp_id": auth.rp_id,
            "origin": auth.origin,
        }

    @app.post("/api/enroll/options")
    def enroll_options(body: EnrollOptionsBody) -> dict[str, Any]:
        require_bootstrap(body.bootstrap_token)
        return {"options": auth.registration_options()}

    @app.post("/api/enroll")
    def enroll(body: EnrollBody) -> dict[str, Any]:
        require_bootstrap(body.bootstrap_token)
        try:
            ciphertext = b64u_decode(body.encrypted_secret.ciphertext)
            iv = b64u_decode(body.encrypted_secret.iv)
        except VaultError:
            raise HTTPException(400, "invalid encrypted secret") from None
        verified = auth.verify_registration(body.credential)
        try:
            # One transaction: the token is spent if and only if the credential is stored.
            vault.enroll_credential(
                body.bootstrap_token,
                verified.credential_id,
                verified.credential_public_key,
                verified.sign_count,
                ciphertext,
                iv,
            )
        except BootstrapTokenError as exc:
            raise HTTPException(401, str(exc)) from None
        except VaultError as exc:
            raise HTTPException(400, str(exc)) from None
        log.info("enrolled a passkey")
        return {"ok": True}

    def require_unlock_state(allow_unknown: bool) -> None:
        state = read_mac_state(mac_state_path)
        if state == "unlocked":
            raise HTTPException(409, "Mac is already unlocked — refusing to type password.")
        if state != "locked" and not allow_unknown:
            raise HTTPException(
                409,
                "Mac lock state is unknown — confirm FileVault/login-screen override to unlock.",
            )

    @app.post("/api/assert/options")
    def assert_options(body: AssertOptionsBody) -> dict[str, Any]:
        if body.action not in ACTIONS:
            raise HTTPException(400, "unsupported action")
        if body.action == UNLOCK:
            require_unlock_state(body.allow_unknown)
        return {"options": auth.authentication_options(body.action)}

    @app.post("/api/unlock")
    def unlock(body: UnlockBody) -> dict[str, Any]:
        require_unlock_state(body.allow_unknown)
        credential = auth.verify_authentication(body.credential, UNLOCK)
        try:
            password = vault.decrypt(credential.credential_id, b64u_decode(body.key_b64))
        except VaultError:
            raise HTTPException(400, "vault key rejected") from None
        inhibit_duration = max(INHIBIT_SECONDS, 2.0 + len(password) * 0.06)
        with hid_lock:
            require_unlock_state(body.allow_unknown)
            try:
                set_inhibit(inhibit_path, inhibit_duration)  # pointer off while we type
            except OSError:
                raise HTTPException(503, "pointer inhibit unavailable") from None
            try:
                if not keyboard.dry_run:
                    time.sleep(SETTLE_SECONDS)
                require_unlock_state(body.allow_unknown)
                keyboard.wake()
                # Waking the display can take long enough for another report to arrive.
                require_unlock_state(body.allow_unknown)
                keyboard.type_text(password, press_enter=True)
            finally:
                clear_inhibit(inhibit_path)
        log.info("unlock typed")
        return {"ok": True}

    @app.post("/api/lock")
    def lock(body: LockBody) -> dict[str, Any]:
        auth.verify_authentication(body.credential, LOCK)
        with hid_lock:
            keyboard.lock()
        log.info("lock sent")
        return {"ok": True}

    return app


def main() -> None:
    """Console entry point: ``pikm-web``."""
    import uvicorn

    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    uvicorn.run(create_web_app(), host=HOST, port=PORT, access_log=False)
