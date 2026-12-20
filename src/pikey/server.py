"""FastAPI server for pikey: passkey-gated typing of a secret over USB HID."""

from __future__ import annotations

import logging
import os
import threading
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from pikey.auth import PURPOSE_KEY, PURPOSE_UNLOCK, PasskeyAuth
from pikey.hid import SPECIAL_KEYS, HIDDevice, HIDError
from pikey.vault import MODE_PRF, Vault, VaultError, b64u_decode, b64u_encode

log = logging.getLogger("pikey.server")

STATIC_DIR = Path(__file__).parent / "static"
HOST, PORT = "127.0.0.1", 8787  # loopback only; a reverse proxy adds HTTPS
DEFAULT_LABEL = "Passkey"
MAX_LABEL_CHARS = 64


class RegisterOptionsBody(BaseModel):
    bootstrap_token: str = Field(max_length=512)
    label: str | None = Field(default=None, max_length=256)


class EncryptedSecret(BaseModel):
    ciphertext: str = Field(max_length=4096)
    iv: str = Field(max_length=64)


class RegisterVerifyBody(BaseModel):
    bootstrap_token: str = Field(max_length=512)
    credential: dict[str, Any]
    label: str | None = Field(default=None, max_length=256)
    encrypted_secret: EncryptedSecret | None = None
    plaintext_secret: str | None = Field(default=None, max_length=1024)


class UnlockVerifyBody(BaseModel):
    credential: dict[str, Any]
    prf_output_b64: str | None = Field(default=None, max_length=128)


class KeyVerifyBody(BaseModel):
    credential: dict[str, Any]
    key: str = Field(max_length=32)


def _clean_label(*candidates: str | None) -> str:
    for candidate in candidates:
        label = "".join(ch for ch in (candidate or "") if ch.isprintable()).strip()
        if label:
            return label[:MAX_LABEL_CHARS]
    return DEFAULT_LABEL


def create_app(
    data_dir: str | os.PathLike[str] | None = None,
    hid: Any = None,
    origin: str | None = None,
) -> FastAPI:
    """Build the app. Unset arguments fall back to ``PIKEY_*`` environment variables."""
    vault = Vault(data_dir)
    auth = PasskeyAuth(vault, origin=origin)
    if hid is None:
        dry_run = os.environ.get("PIKEY_DRY_RUN", "").strip().lower() in {"1", "true", "yes", "on"}
        hid = HIDDevice(dry_run=dry_run)
    hid_lock = threading.Lock()  # one HID action at a time

    # No interactive docs or schema: keep the surface to exactly the API below.
    app = FastAPI(title="pikey", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.vault = vault
    app.state.auth = auth

    # ------------------------------------------------------------- middleware

    @app.middleware("http")
    async def security(request: Request, call_next):
        # Browsers send Origin on every POST, cross-origin or not, so requiring
        # an exact match blocks CSRF and DNS rebinding.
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

    # ----------------------------------------------------------------- errors
    # AuthError and RateLimited are HTTPExceptions, so FastAPI renders them itself.

    @app.exception_handler(RequestValidationError)
    async def on_validation_error(_: Request, exc: RequestValidationError):
        # FastAPI's default 422 echoes the offending input, which here could be
        # a password or bootstrap token.
        return JSONResponse({"detail": "invalid request body"}, status_code=422)

    @app.exception_handler(VaultError)
    async def on_vault_error(_: Request, exc: VaultError):
        log.error("vault error: %s", exc)
        return JSONResponse({"detail": "vault error"}, status_code=500)

    @app.exception_handler(HIDError)
    async def on_hid_error(_: Request, exc: HIDError):
        # Class name only, in case a HID message ever includes typed text.
        log.error("HID error (%s)", type(exc).__name__)
        return JSONResponse({"detail": "USB HID device error"}, status_code=503)

    # ----------------------------------------------------------------- helpers

    def require_bootstrap(token: str) -> None:
        auth.limiter.check()
        if not vault.verify_bootstrap_token(token):
            auth.limiter.record_failure()
            log.warning("rejected bootstrap token")
            raise HTTPException(401, "invalid or already used bootstrap token")

    # ------------------------------------------------------------------ routes
    # Handlers are plain ``def`` so FastAPI runs them in its thread pool; HID
    # writes block for as long as the typing takes.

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
            "vault_mode": vault.vault_mode,
            "hid_ready": hid.is_ready(),
            "has_bootstrap_token": vault.has_bootstrap_token,
            "rp_id": auth.rp_id,
            "origin": auth.origin,
            "locked_out": auth.limiter.locked_out,
        }

    @app.post("/api/register/options")
    def register_options(body: RegisterOptionsBody) -> dict[str, Any]:
        require_bootstrap(body.bootstrap_token)
        options = auth.registration_options(_clean_label(body.label))
        return {"options": options, "prf_salt": b64u_encode(vault.prf_salt())}

    @app.post("/api/register/verify")
    def register_verify(body: RegisterVerifyBody) -> dict[str, Any]:
        require_bootstrap(body.bootstrap_token)
        if (body.encrypted_secret is None) == (body.plaintext_secret is None):
            raise HTTPException(400, "send exactly one of encrypted_secret or plaintext_secret")
        if body.plaintext_secret is not None and not (
            body.plaintext_secret and all(" " <= ch <= "~" for ch in body.plaintext_secret)
        ):
            raise HTTPException(400, "the secret must be non-empty printable US ASCII")

        verified, pending = auth.verify_registration(body.credential)
        try:
            if body.encrypted_secret is not None:
                sealed = body.encrypted_secret
                secret = vault.seal_prf(sealed.ciphertext, sealed.iv)
            else:
                secret = vault.seal_local(body.plaintext_secret, verified.credential_id)
        except VaultError as exc:
            raise HTTPException(400, str(exc)) from None

        # Burn the token before storing anything: if two requests race, exactly
        # one wins, and a storage failure leaves the token spent (fail closed).
        if not vault.consume_bootstrap_token(body.bootstrap_token):
            auth.limiter.record_failure()
            raise HTTPException(401, "invalid or already used bootstrap token")
        label = _clean_label(body.label, pending.data.get("label"))
        vault.add_credential(
            credential_id=verified.credential_id,
            public_key=verified.credential_public_key,
            sign_count=verified.sign_count,
            label=label,
            secret=secret,
        )
        auth.limiter.reset()
        log.info("registered passkey %r in %s mode", label, secret["mode"])
        return {"ok": True, "vault_mode": secret["mode"]}

    @app.post("/api/unlock/options")
    def unlock_options() -> dict[str, Any]:
        options = auth.authentication_options(PURPOSE_UNLOCK)
        mode = vault.vault_mode
        salt = vault.stored_prf_salt() if mode == MODE_PRF else None
        return {
            "options": options,
            "prf_salt": b64u_encode(salt) if salt else None,
            "vault_mode": mode,
        }

    @app.post("/api/unlock/verify")
    def unlock_verify(body: UnlockVerifyBody) -> dict[str, Any]:
        credential = auth.verify_authentication(body.credential, PURPOSE_UNLOCK)
        try:
            prf_output = b64u_decode(body.prf_output_b64) if body.prf_output_b64 else None
            password = vault.decrypt(credential.credential_id, prf_output)
        except VaultError as exc:
            raise HTTPException(400, str(exc)) from None
        with hid_lock:
            hid.wake()
            hid.type_text(password, press_enter=True)
        log.info("unlock typed for passkey %r", credential.label)
        return {"ok": True}

    @app.post("/api/key/options")
    def key_options() -> dict[str, Any]:
        return {"options": auth.authentication_options(PURPOSE_KEY)}

    @app.post("/api/key/verify")
    def key_verify(body: KeyVerifyBody) -> dict[str, Any]:
        if body.key not in SPECIAL_KEYS:
            raise HTTPException(400, "unsupported key")
        credential = auth.verify_authentication(body.credential, PURPOSE_KEY)
        with hid_lock:
            hid.send_special_key(body.key)
        log.info("sent %s key for passkey %r", body.key, credential.label)
        return {"ok": True}

    return app


def main() -> None:
    """Console entry point: ``pikey-server``."""
    import uvicorn

    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    uvicorn.run(create_app(), host=HOST, port=PORT, log_level="info")


if __name__ == "__main__":
    main()
